package solver

import (
	"fmt"
	"os"

	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

var UserAgent = envOr("JSD_UA", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36")

var SecChUa = envOr("JSD_CHUA", `"Chromium";v="148", "Google Chrome";v="148", "Not/A)Brand";v="99"`)

var ChromeVer = envOr("JSD_CHROME_VER", "148.0.0.0")

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

const DefaultProfile = "chrome_146"

type ClientConfig struct {
	Proxy          string
	Profile        string
	TimeoutSeconds int
}

func BuildClient(cfg ClientConfig) (tls_client.HttpClient, error) {
	profile := profiles.Chrome_146
	if cfg.Profile != "" {
		p, ok := profiles.MappedTLSClients[cfg.Profile]
		if !ok {
			return nil, fmt.Errorf("unknown tls profile %q", cfg.Profile)
		}
		profile = p
	}

	timeout := cfg.TimeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}

	opts := []tls_client.HttpClientOption{
		tls_client.WithTimeoutSeconds(timeout),
		tls_client.WithClientProfile(profile),
		tls_client.WithCookieJar(tls_client.NewCookieJar()),
		tls_client.WithRandomTLSExtensionOrder(),
		tls_client.WithDisableHttp3(),
	}
	if cfg.Proxy != "" {
		opts = append(opts, tls_client.WithProxyUrl(cfg.Proxy))
	}

	return tls_client.NewHttpClient(tls_client.NewNoopLogger(), opts...)
}
