package solver

import (
	_ "embed"
	"net/url"
	"strings"
	"time"

	"github.com/iancoleman/orderedmap"
)

//go:embed fingerprint_template.json
var fingerprintTemplate string

func generateFingerprint(targetURL string) *orderedmap.OrderedMap {
	origin := originFromURL(targetURL)
	host := ""
	baseURI := targetURL
	if u, err := url.Parse(targetURL); err == nil {
		host = u.Host
		if u.Path == "" || u.Path == "/" {
			baseURI = origin + "/"
		}
	}
	lastMod := time.Now().Format("01/02/2006 15:04:05")

	s := fingerprintTemplate
	if ChromeVer != "148.0.0.0" {
		s = strings.ReplaceAll(s, "Chrome/148.0.0.0", "Chrome/"+ChromeVer)
	}
	s = strings.ReplaceAll(s, "__BASEURI__", jsonEscape(baseURI))
	s = strings.ReplaceAll(s, "__ORIGIN__", jsonEscape(origin))
	s = strings.ReplaceAll(s, "__HOST__", jsonEscape(host))
	s = strings.ReplaceAll(s, "__LASTMOD__", jsonEscape(lastMod))

	o := orderedmap.New()
	_ = o.UnmarshalJSON([]byte(s))
	return o
}

func jsonEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
