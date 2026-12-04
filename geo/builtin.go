package geo

import "net/netip"

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	thisNetV4Prefix = netip.MustParsePrefix("0.0.0.0/8")
	broadcastV4     = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	v6UniqueLocal   = netip.MustParsePrefix("fc00::/7")
)

// Count of canonical private/LAN CIDR blocks covered by isBuiltinPrivateIP.
const builtinPrivatePrefixCount = 14

func isBuiltinPrivateIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	if ip.Is4() {
		return cgnatPrefix.Contains(ip) ||
			thisNetV4Prefix.Contains(ip) ||
			ip == broadcastV4
	}
	return v6UniqueLocal.Contains(ip)
}

var builtinStarterDomains = map[string][]string{
	"by": {
		"by",
	},
	"ru": {
		"ru",
		"su",
		"xn--p1ai",
		"yandex.com",
		"yandex.net",
		"vk.com",
		"habr.com",
	},
	"private": {
		"localhost",
		"local",
		"internal",
		"intranet",
		"lan",
		"home.arpa",
		"localhost.localdomain",
		"localdomain",
		"corp",
		"home",
		"test",
		"invalid",
		"example",
		"example.com",
		"example.net",
		"example.org",
	},
	"youtube": {
		"youtube.com",
		"youtu.be",
		"ytimg.com",
		"googlevideo.com",
		"youtube-nocookie.com",
		"youtubei.googleapis.com",
		"yt3.ggpht.com",
		"ggpht.com",
		"youtube.googleapis.com",
		"youtubekids.com",
		"yt.be",
		"withyoutube.com",
	},
	"github": {
		"github.com",
		"githubusercontent.com",
		"github.io",
		"githubassets.com",
		"githubapp.com",
		"github.dev",
		"ghcr.io",
		"git.io",
		"githubstatus.com",
		"githubcopilot.com",
		"githubnext.com",
		"dependabot.com",
	},
	"telegram": {
		"telegram.org",
		"t.me",
		"telegram.me",
		"telegra.ph",
		"telesco.pe",
		"tdesktop.com",
		"tg.dev",
		"telegram.dog",
		"telegram.space",
		"tx.me",
		"cdn-telegram.org",
		"fragment.com",
	},
	"openai": {
		"openai.com",
		"chatgpt.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"sora.com",
		"openai.org",
		"openaicdn.com",
	},
	"ai": {
		"openai.com",
		"chatgpt.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"sora.com",
		"openai.org",
		"openaicdn.com",
		"anthropic.com",
		"claude.ai",
		"claude.com",
		"gemini.google.com",
		"aistudio.google.com",
		"generativelanguage.googleapis.com",
		"deepmind.google",
		"perplexity.ai",
		"huggingface.co",
		"hf.co",
		"mistral.ai",
		"x.ai",
		"grok.com",
		"cohere.com",
		"cohere.ai",
		"deepseek.com",
		"cursor.sh",
		"cursor.com",
		"copilot.microsoft.com",
		"githubcopilot.com",
		"poe.com",
		"replicate.com",
		"together.ai",
		"groq.com",
		"midjourney.com",
		"stability.ai",
	},
	"ads": {
		"doubleclick.net",
		"googlesyndication.com",
		"googleadservices.com",
		"google-analytics.com",
		"googletagmanager.com",
		"adservice.google.com",
		"ads.yahoo.com",
		"adnxs.com",
		"adsrvr.org",
		"advertising.com",
		"criteo.com",
		"outbrain.com",
		"taboola.com",
		"scorecardresearch.com",
		"quantserve.com",
		"pubmatic.com",
		"rubiconproject.com",
		"openx.net",
		"appnexus.com",
		"moatads.com",
		"adroll.com",
		"appsflyer.com",
		"adjust.com",
		"branch.io",
		"an.yandex.ru",
		"mc.yandex.ru",
		"ad.mail.ru",
	},
	"category-ads-all": {
		"doubleclick.net",
		"googlesyndication.com",
		"googleadservices.com",
		"google-analytics.com",
		"googletagmanager.com",
		"adservice.google.com",
		"ads.yahoo.com",
		"adnxs.com",
		"adsrvr.org",
		"advertising.com",
		"criteo.com",
		"outbrain.com",
		"taboola.com",
		"scorecardresearch.com",
		"quantserve.com",
		"pubmatic.com",
		"rubiconproject.com",
		"openx.net",
		"appnexus.com",
		"moatads.com",
		"adroll.com",
		"appsflyer.com",
		"adjust.com",
		"branch.io",
		"an.yandex.ru",
		"mc.yandex.ru",
		"ad.mail.ru",
		"amazon-adsystem.com",
		"ads-twitter.com",
		"ads.linkedin.com",
		"ads.tiktok.com",
		"adcolony.com",
		"unityads.unity3d.com",
		"vungle.com",
		"chartboost.com",
		"applovin.com",
		"ironsrc.com",
		"mopub.com",
		"smaato.net",
		"mediavine.com",
		"adthrive.com",
	},
	"minecraft": {
		"minecraft.net",
		"mojang.com",
		"minecraftservices.com",
		"minecraft-services.net",
		"xboxlive.com",
		"minecraft.wiki",
		"curseforge.com",
		"modrinth.com",
		"papermc.io",
		"spigotmc.org",
		"minecraftforge.net",
		"fabricmc.net",
		"optifine.net",
		"hypixel.net",
	},
	"opencode": {
		"opencode.ai",
		"opencode.dev",
		"models.dev",
		"sst.dev",
		"openrouter.ai",
	},
}

func buildBuiltinSites() map[string]*siteCategory {
	out := make(map[string]*siteCategory, len(builtinStarterDomains))
	for cat, roots := range builtinStarterDomains {
		sc := newSiteCategory()
		for _, r := range roots {
			sc.addRule(domainTypeRoot, r, nil)
		}
		out[cat] = sc
	}
	return out
}
