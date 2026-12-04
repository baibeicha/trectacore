package geo

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type domainRuleType uint8

const (
	domainTypePlain domainRuleType = 0 // keyword / substring
	domainTypeRegex domainRuleType = 1 // regexp
	domainTypeRoot  domainRuleType = 2 // root domain + subdomains
	domainTypeFull  domainRuleType = 3 // exact domain
)

type siteMatcher struct {
	full     map[string]struct{}
	roots    map[string]struct{}
	keywords []string
	regexes  []*regexp.Regexp
}

func (m *siteMatcher) add(typ domainRuleType, val string, re *regexp.Regexp) {
	switch typ {
	case domainTypeFull:
		if m.full == nil {
			m.full = make(map[string]struct{})
		}
		m.full[val] = struct{}{}
	case domainTypeRoot:
		if m.roots == nil {
			m.roots = make(map[string]struct{})
		}
		m.roots[val] = struct{}{}
	case domainTypePlain:
		m.keywords = append(m.keywords, val)
	case domainTypeRegex:
		if re != nil {
			m.regexes = append(m.regexes, re)
		}
	}
}

func (m *siteMatcher) match(host string) bool {
	if m == nil || host == "" {
		return false
	}
	if len(m.full) > 0 {
		if _, ok := m.full[host]; ok {
			return true
		}
	}
	if len(m.roots) > 0 {
		if matchRootSet(m.roots, host) {
			return true
		}
	}
	for _, kw := range m.keywords {
		if kw != "" && strings.Contains(host, kw) {
			return true
		}
	}
	for _, re := range m.regexes {
		if re != nil && re.MatchString(host) {
			return true
		}
	}
	return false
}

func matchRootSet(roots map[string]struct{}, host string) bool {
	if _, ok := roots[host]; ok {
		return true
	}
	for i := 0; i < len(host); i++ {
		if host[i] == '.' && i+1 < len(host) {
			if _, ok := roots[host[i+1:]]; ok {
				return true
			}
		}
	}
	return false
}

type siteAttrRule struct {
	typ   domainRuleType
	val   string
	re    *regexp.Regexp
	attrs []string
}

func (r siteAttrRule) hasAttr(attr string) bool {
	return slices.Contains(r.attrs, attr)
}

func (r siteAttrRule) match(host string) bool {
	switch r.typ {
	case domainTypeFull:
		return host == r.val
	case domainTypeRoot:
		return host == r.val || strings.HasSuffix(host, "."+r.val)
	case domainTypePlain:
		return r.val != "" && strings.Contains(host, r.val)
	case domainTypeRegex:
		return r.re != nil && r.re.MatchString(host)
	default:
		return false
	}
}

type siteCategory struct {
	all       siteMatcher
	untagged  siteMatcher
	byAttr    map[string]*siteMatcher
	attrRules []siteAttrRule
	ruleCount int
}

func newSiteCategory() *siteCategory {
	return &siteCategory{}
}

func (sc *siteCategory) addRule(typ domainRuleType, rawVal string, attrs []string) error {
	var val string
	var re *regexp.Regexp
	switch typ {
	case domainTypeFull, domainTypeRoot:
		val = normalizeHost(rawVal)
		if val == "" {
			return nil
		}
	case domainTypePlain:
		val = strings.ToLower(strings.TrimSpace(rawVal))
		if val == "" {
			return nil
		}
	case domainTypeRegex:
		pattern := strings.TrimSpace(rawVal)
		if pattern == "" {
			return nil
		}
		var err error
		re, err = regexp.Compile(pattern)
		if err != nil {
			return err
		}
		val = pattern
	default:
		return fmt.Errorf("unsupported domain rule type %d", typ)
	}

	sc.all.add(typ, val, re)
	sc.ruleCount++

	if len(attrs) == 0 {
		sc.untagged.add(typ, val, re)
		return nil
	}

	normAttrs := make([]string, 0, len(attrs))
	for _, a := range attrs {
		na := normalizeCode(a)
		if na == "" || slices.Contains(normAttrs, na) {
			continue
		}
		normAttrs = append(normAttrs, na)
		if sc.byAttr == nil {
			sc.byAttr = make(map[string]*siteMatcher)
		}
		am := sc.byAttr[na]
		if am == nil {
			am = &siteMatcher{}
			sc.byAttr[na] = am
		}
		am.add(typ, val, re)
	}
	sc.attrRules = append(sc.attrRules, siteAttrRule{
		typ:   typ,
		val:   val,
		re:    re,
		attrs: normAttrs,
	})
	return nil
}

func (sc *siteCategory) match(attr string, negated bool, host string) bool {
	if sc == nil || host == "" {
		return false
	}
	if attr == "" {
		return sc.all.match(host)
	}
	if !negated {
		if sc.byAttr == nil {
			return false
		}
		am := sc.byAttr[attr]
		return am != nil && am.match(host)
	}
	if sc.untagged.match(host) {
		return true
	}
	for _, r := range sc.attrRules {
		if !r.hasAttr(attr) && r.match(host) {
			return true
		}
	}
	return false
}

type pendingInclude struct {
	target string
	attrs  []string
}

type parsedSiteEntry struct {
	category string
	typ      domainRuleType
	val      string
	attrs    []string
	include  string
}

func loadGeoSiteDir(dir string) (map[string]*siteCategory, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("geo: read geosite dir %q: %w", dir, err)
	}
	sites := make(map[string]*siteCategory)
	includes := make(map[string][]pendingInclude)

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))
		switch ext {
		case ".txt", ".list", ".conf", ".geosite", "":
		default:
			continue
		}
		fullPath := filepath.Join(dir, name)
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, fmt.Errorf("geo: read geosite file %q: %w", fullPath, err)
		}
		defaultCat := defaultCodeFromPath(name)
		parsed, err := parseGeoSiteTextEntries(data, defaultCat)
		if err != nil {
			return nil, fmt.Errorf("geo: parse geosite file %q: %w", fullPath, err)
		}
		for _, pe := range parsed {
			cat := pe.category
			if cat == "" {
				continue
			}
			sc := sites[cat]
			if sc == nil {
				sc = newSiteCategory()
				sites[cat] = sc
			}
			if pe.include != "" {
				includes[cat] = append(includes[cat], pendingInclude{
					target: pe.include,
					attrs:  pe.attrs,
				})
				continue
			}
			if err := sc.addRule(pe.typ, pe.val, pe.attrs); err != nil {
				return nil, fmt.Errorf("geo: parse geosite file %q: %w", fullPath, err)
			}
		}
	}

	if len(includes) > 0 {
		rawRulesByCat := make(map[string][]parsedSiteEntry)
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			ext := strings.ToLower(filepath.Ext(name))
			switch ext {
			case ".txt", ".list", ".conf", ".geosite", "":
			default:
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return nil, err
			}
			parsed, err := parseGeoSiteTextEntries(data, defaultCodeFromPath(name))
			if err != nil {
				return nil, err
			}
			for _, pe := range parsed {
				if pe.include == "" {
					rawRulesByCat[pe.category] = append(rawRulesByCat[pe.category], pe)
				}
			}
		}

		for cat := range includes {
			sc := sites[cat]
			visited := map[string]bool{cat: true}
			var resolve func(cur string, filterAttrs []string) error
			resolve = func(cur string, filterAttrs []string) error {
				for _, inc := range includes[cur] {
					if visited[inc.target] {
						continue
					}
					visited[inc.target] = true
					for _, pe := range rawRulesByCat[inc.target] {
						if len(inc.attrs) > 0 && !containsAllAttrs(pe.attrs, inc.attrs) {
							continue
						}
						if err := sc.addRule(pe.typ, pe.val, pe.attrs); err != nil {
							return err
						}
					}
					if err := resolve(inc.target, inc.attrs); err != nil {
						return err
					}
				}
				return nil
			}
			if err := resolve(cat, nil); err != nil {
				return nil, err
			}
		}
	}

	return sites, nil
}

func containsAllAttrs(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

func loadGeoSiteTextBytes(data []byte, defaultCat string) (map[string]*siteCategory, error) {
	parsed, err := parseGeoSiteTextEntries(data, defaultCat)
	if err != nil {
		return nil, err
	}
	sites := make(map[string]*siteCategory)
	for _, pe := range parsed {
		if pe.include != "" {
			continue
		}
		cat := pe.category
		if cat == "" {
			return nil, fmt.Errorf("missing geosite category for rule %q", pe.val)
		}
		sc := sites[cat]
		if sc == nil {
			sc = newSiteCategory()
			sites[cat] = sc
		}
		if err := sc.addRule(pe.typ, pe.val, pe.attrs); err != nil {
			return nil, err
		}
	}
	return sites, nil
}

func parseGeoSiteTextEntries(data []byte, defaultCat string) ([]parsedSiteEntry, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	var out []parsedSiteEntry
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "//") {
			continue
		}
		line := stripGeoSiteComment(raw)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ruleTok := fields[0]
		var attrs []string
		for _, tok := range fields[1:] {
			if strings.HasPrefix(tok, "@") {
				a := normalizeCode(tok[1:])
				if a != "" {
					attrs = append(attrs, a)
				}
			}
		}

		cat := defaultCat
		typ, val, includeTarget, explicitCat, ok := parseGeoSiteRuleToken(ruleTok)
		if !ok {
			return nil, fmt.Errorf("line %d: invalid geosite rule %q", lineNo, ruleTok)
		}
		if explicitCat != "" {
			cat = explicitCat
		}
		if cat == "" {
			return nil, fmt.Errorf("line %d: missing category for rule %q", lineNo, ruleTok)
		}
		out = append(out, parsedSiteEntry{
			category: cat,
			typ:      typ,
			val:      val,
			attrs:    attrs,
			include:  includeTarget,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func stripGeoSiteComment(line string) string {
	// Strip comments that appear at the start of line or after whitespace so
	// regex patterns containing '#' are preserved.
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
		if i+1 < len(line) && line[i] == '/' && line[i+1] == '/' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func parseGeoSiteRuleToken(tok string) (typ domainRuleType, val, includeTarget, explicitCat string, ok bool) {
	prefix, rest, hasColon := strings.Cut(tok, ":")
	if !hasColon {
		return domainTypeRoot, tok, "", "", tok != ""
	}
	lp := strings.ToLower(strings.TrimSpace(prefix))
	switch lp {
	case "full":
		return domainTypeFull, rest, "", "", rest != ""
	case "regexp", "regex":
		return domainTypeRegex, rest, "", "", rest != ""
	case "domain":
		return domainTypeRoot, rest, "", "", rest != ""
	case "keyword", "plain":
		return domainTypePlain, rest, "", "", rest != ""
	case "include":
		return 0, "", normalizeCode(rest), "", normalizeCode(rest) != ""
	default:
		// Support "<category>:<rule>" syntax in single-file geosite lists.
		cat := normalizeCode(prefix)
		if cat == "" || rest == "" {
			return 0, "", "", "", false
		}
		subTyp, subVal, subInc, _, subOK := parseGeoSiteRuleToken(rest)
		if !subOK {
			return 0, "", "", "", false
		}
		return subTyp, subVal, subInc, cat, true
	}
}
