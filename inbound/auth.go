package inbound

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"

	"github.com/baibeicha/trectacore/pipeline"
)

// Authenticator validates inbound HTTP Proxy-Authorization (Basic/Bearer) and
// SOCKS5 RFC 1929 username/password credentials against configured policies.
type Authenticator struct {
	required       bool
	allowAnonymous bool
	mode           string
	users          []UserSpec
	tokens         []string
}

// NewAuthenticator compiles an Authenticator from an optional AuthSpec and UserSpec list.
func NewAuthenticator(auth *AuthSpec, users []UserSpec) (*Authenticator, error) {
	a := &Authenticator{}
	var combinedUsers []UserSpec

	if auth != nil {
		a.mode = strings.ToLower(strings.TrimSpace(auth.Mode))
		a.allowAnonymous = auth.AllowAnonymous
		a.required = auth.Required && !auth.AllowAnonymous && a.mode != "none"
		for _, u := range auth.Users {
			combinedUsers = append(combinedUsers, cloneUserSpec(u))
		}
		for _, tok := range auth.Tokens {
			if tok != "" {
				a.tokens = append(a.tokens, tok)
			}
		}
	} else if len(users) > 0 {
		a.required = true
	}

	for _, u := range users {
		combinedUsers = append(combinedUsers, cloneUserSpec(u))
	}
	a.users = combinedUsers
	return a, nil
}

// Required reports whether clients must supply valid credentials.
func (a *Authenticator) Required() bool {
	return a != nil && a.required
}

func (a *Authenticator) hasCredentials() bool {
	return a != nil && (len(a.users) > 0 || len(a.tokens) > 0)
}

func (a *Authenticator) allowsMethod(method string) bool {
	if a == nil || a.mode == "" || a.mode == "any" || a.mode == "none" {
		return true
	}
	switch method {
	case "basic":
		return a.mode == "basic" || a.mode == "userpass"
	case "bearer":
		return a.mode == "bearer"
	case "socks5":
		return a.mode == "userpass" || a.mode == "basic"
	default:
		return false
	}
}

// AuthenticateHTTP parses and validates the Proxy-Authorization header on r.
func (a *Authenticator) AuthenticateHTTP(r *http.Request) (pipeline.Subject, bool, error) {
	return a.authenticateHTTP(r, false)
}

func (a *Authenticator) authenticateHTTP(r *http.Request, forceRequired bool) (pipeline.Subject, bool, error) {
	required := forceRequired || a.Required()
	if r == nil {
		if required {
			return pipeline.Subject{}, false, errors.New("inbound: proxy authentication required")
		}
		return pipeline.Subject{}, true, nil
	}

	hdr := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if hdr == "" {
		if required {
			return pipeline.Subject{}, false, errors.New("inbound: proxy authentication required")
		}
		return pipeline.Subject{}, true, nil
	}

	scheme, rest, ok := strings.Cut(hdr, " ")
	if !ok {
		return pipeline.Subject{}, false, errors.New("inbound: malformed Proxy-Authorization header")
	}

	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "basic":
		if !a.allowsMethod("basic") {
			return pipeline.Subject{}, false, errors.New("inbound: basic proxy authentication disabled")
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
		if err != nil {
			return pipeline.Subject{}, false, fmt.Errorf("inbound: invalid basic proxy credentials: %w", err)
		}
		username, password, ok := strings.Cut(string(decoded), ":")
		if !ok {
			return pipeline.Subject{}, false, errors.New("inbound: malformed basic proxy credentials")
		}
		if !a.hasCredentials() && !required {
			subj := pipeline.ParseUsernameRouting(username)
			subj.AuthMethod = "basic"
			return subj, true, nil
		}
		matched := a.matchUserPassword(username, password)
		if matched != nil {
			return subjectFromUser(*matched, username, "basic", true), true, nil
		}
		return pipeline.Subject{}, false, errors.New("inbound: invalid basic proxy credentials")

	case "bearer":
		if !a.allowsMethod("bearer") {
			return pipeline.Subject{}, false, errors.New("inbound: bearer proxy authentication disabled")
		}
		token := strings.TrimSpace(rest)
		if token == "" {
			return pipeline.Subject{}, false, errors.New("inbound: empty bearer token")
		}
		if !a.hasCredentials() && !required {
			return pipeline.Subject{
				ID:         "bearer",
				AuthMethod: "bearer",
			}, true, nil
		}
		if matched := a.matchUserToken(token); matched != nil {
			id := matched.ID
			if id == "" {
				id = matched.Username
			}
			if id == "" {
				id = "bearer"
			}
			return pipeline.Subject{
				ID:         id,
				AuthMethod: "bearer",
				Tags:       maps.Clone(matched.Tags),
			}, true, nil
		}
		if a.matchFlatToken(token) {
			return pipeline.Subject{
				ID:         "bearer",
				AuthMethod: "bearer",
			}, true, nil
		}
		return pipeline.Subject{}, false, errors.New("inbound: invalid bearer token")

	default:
		return pipeline.Subject{}, false, fmt.Errorf("inbound: unsupported proxy auth scheme %q", scheme)
	}
}

// AuthenticateSOCKS5 validates RFC 1929 username/password credentials against configured users.
func (a *Authenticator) AuthenticateSOCKS5(username, password string) (pipeline.Subject, bool) {
	return a.authenticateSOCKS5(username, password, false)
}

func (a *Authenticator) authenticateSOCKS5(username, password string, forceRequired bool) (pipeline.Subject, bool) {
	required := forceRequired || a.Required()
	if !a.hasCredentials() && !required {
		return pipeline.ParseUsernameRouting(username), true
	}
	if !a.allowsMethod("socks5") {
		return pipeline.Subject{}, false
	}
	matched := a.matchUserPassword(username, password)
	if matched == nil {
		return pipeline.Subject{}, false
	}
	return subjectFromUser(*matched, username, "socks5-userpass", false), true
}

func (a *Authenticator) matchUserPassword(username, password string) *UserSpec {
	if a == nil {
		return nil
	}
	var matched *UserSpec
	for i := range a.users {
		u := &a.users[i]
		if u.Password == "" {
			continue
		}
		expectedUser := u.Username
		if expectedUser == "" {
			expectedUser = u.ID
		}
		if expectedUser == "" {
			continue
		}
		userOK := constantTimeEqual(username, expectedUser)
		passOK := constantTimeEqual(password, u.Password)
		if userOK && passOK && matched == nil {
			matched = u
		}
	}
	return matched
}

func (a *Authenticator) matchUserToken(token string) *UserSpec {
	if a == nil {
		return nil
	}
	var matched *UserSpec
	for i := range a.users {
		u := &a.users[i]
		if u.Token == "" {
			continue
		}
		if constantTimeEqual(token, u.Token) && matched == nil {
			matched = u
		}
	}
	return matched
}

func (a *Authenticator) matchFlatToken(token string) bool {
	if a == nil {
		return false
	}
	matched := false
	for _, t := range a.tokens {
		if t == "" {
			continue
		}
		if constantTimeEqual(token, t) {
			matched = true
		}
	}
	return matched
}

func subjectFromUser(u UserSpec, username, defaultAuthMethod string, forceAuthMethod bool) pipeline.Subject {
	subj := pipeline.ParseUsernameRouting(username)
	if u.ID != "" {
		subj.ID = u.ID
	} else if subj.ID == "" {
		if u.Username != "" {
			subj.ID = u.Username
		}
	}
	if len(u.Tags) > 0 {
		if subj.Tags == nil {
			subj.Tags = make(map[string]string, len(u.Tags))
		}
		for k, v := range u.Tags {
			subj.Tags[k] = v
		}
	}
	if forceAuthMethod || subj.AuthMethod != "username-tags" {
		subj.AuthMethod = defaultAuthMethod
	}
	return subj
}

func cloneUserSpec(u UserSpec) UserSpec {
	if u.Tags != nil {
		u.Tags = maps.Clone(u.Tags)
	}
	return u
}

func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
