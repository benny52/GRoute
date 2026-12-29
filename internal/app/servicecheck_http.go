package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// Never follow a redirect to a new host, an unusual port or plain HTTP.
// A login/consent redirect is a result, not a successful check.
func serviceRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 || len(via) > 3 || req.URL.Scheme != "https" || req.URL.User != nil || !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
		return http.ErrUseLastResponse
	}
	return nil
}

func probeService(ctx context.Context, client *http.Client, site serviceSite) ServiceResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+site.host+"/", nil)
	if err != nil {
		return ServiceResult{State: "failed", Detail: "Не удалось подготовить проверку"}
	}
	req.Header.Set("Accept", "text/html,application/json")
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("User-Agent", "GRoute/ServiceCheck")
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return ServiceResult{State: "failed", Detail: "Сайт не ответил вовремя"}
		}
		return ServiceResult{State: "failed", Detail: "Соединение с сайтом не установлено"}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 384<<10))
	if err != nil {
		return ServiceResult{State: "failed", Detail: "Не удалось прочитать ответ сайта"}
	}
	return classifyService(site.id, resp.StatusCode, resp.Header, string(data))
}

var (
	serviceRegion = regexp.MustCompile("^[A-Z]{2}$")
	youtubeRegion = regexp.MustCompile("\"GL\"[[:space:]]*:[[:space:]]*\"([A-Z]{2})\"")
)

// Report only an explicit country hint from this service. A UI language,
// the server's display name or its emoji are not evidence of the region.
func serviceCountry(id string, headers http.Header, body string) string {
	for _, name := range []string{"X-Country-Code", "CloudFront-Viewer-Country", "X-Geo-Country", "X-Vercel-IP-Country"} {
		v := strings.ToUpper(strings.TrimSpace(headers.Get(name)))
		if serviceRegion.MatchString(v) && v != "XX" && v != "ZZ" {
			return v
		}
	}
	if id == "youtube" {
		if m := youtubeRegion.FindStringSubmatch(body); m != nil && m[1] != "XX" && m[1] != "ZZ" {
			return m[1]
		}
	}
	return ""
}

// Only inspect text, not comments, translations bundled into scripts or
// attributes. A service may insert its region warning after several scripts.
func serviceText(page string) (string, string) {
	if !strings.Contains(page, "<") {
		return "", page
	}
	z := html.NewTokenizer(strings.NewReader(page))
	var title, text strings.Builder
	var skip string
	inTitle := false
	for {
		switch z.Next() {
		case html.ErrorToken:
			return title.String(), strings.Join(strings.Fields(text.String()), " ")
		case html.StartTagToken:
			b, _ := z.TagName()
			name := string(b)
			if skip != "" {
				continue
			}
			switch name {
			case "script", "style", "template", "noscript":
				skip = name
			case "title":
				inTitle = true
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if string(name) == skip {
				skip = ""
			}
			if string(name) == "title" {
				inTitle = false
			}
		case html.TextToken:
			if skip == "" {
				b := z.Text()
				if inTitle {
					title.Write(b)
				}
				text.Write(b)
				text.WriteByte(' ')
			}
		}
	}
}

// Do not send arbitrary response fragments, URLs, credentials or IPs back
// to the renderer. A normal public page does not prove account access.
func classifyService(id string, code int, h http.Header, body string) ServiceResult {
	region := serviceCountry(id, h, body)
	result := func(state, detail string) ServiceResult {
		return ServiceResult{State: state, Detail: detail, Region: region}
	}
	page := strings.ToLower(body)
	title, text := serviceText(page)
	status := fmt.Sprintf("HTTP %d", code)
	switch {
	case code >= 500:
		return result("failed", "Ошибка на стороне сайта · "+status)
	case code == 429:
		return result("unknown", "Слишком много запросов · "+status)
	case h.Get("Cf-Mitigated") == "challenge" || strings.Contains(title, "just a moment") || strings.Contains(title, "captcha") || strings.Contains(title, "verify you are human") || strings.Contains(page, "/cdn-cgi/challenge-platform/") && !strings.Contains(page, "<title>"):
		return result("unknown", "Сайт запросил проверку браузера")
	case code == 451:
		return result("restricted", "Сайт сообщил об ограничении · "+status)
	case code >= 300 && code < 400:
		if id == "disney" && strings.Contains(strings.ToLower(h.Get("Location")), "/unavailable") {
			return result("restricted", "Сервис недоступен в этом регионе")
		}
		return result("unknown", "Сайт перенаправляет на другую страницу")
	}
	if (code >= 400 || strings.HasPrefix(strings.TrimSpace(page), "{")) && (strings.Contains(page, "unsupported_country") || strings.Contains(page, "forbidden-location")) ||
		strings.Contains(text, "not available in your country") || strings.Contains(text, "not available in your region") || strings.Contains(text, "unavailable in your location") || strings.Contains(text, "недоступен в вашем регионе") {
		return result("restricted", "Сервис сообщил об ограничении региона")
	}
	switch {
	case code == 401 || strings.Contains(title, "sign in") || strings.Contains(title, "log in"):
		return result("unknown", "Сервис требует входа в аккаунт")
	case code == 403:
		return result("unknown", "Сервис отклонил запрос · "+status)
	case code != 200:
		return result("unknown", "Неожиданный ответ · "+status)
	case strings.Contains(title, id):
		return result("available", "Открылась страница сервиса")
	default:
		return result("unknown", "Сайт ответил, доступ не подтверждён")
	}
}
