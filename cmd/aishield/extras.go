package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"aishield/internal/shield"
)

const releasesAPI = "https://api.github.com/repos/iuhenio123-cloud/ai-shield/releases/latest"

// Российские и белорусские часовые пояса (macOS — имена IANA, Windows — имена реестра).
var ruZones = []string{"Europe/Moscow", "Europe/Kaliningrad", "Europe/Samara", "Europe/Volgograd", "Europe/Saratov",
	"Europe/Ulyanovsk", "Europe/Astrakhan", "Europe/Kirov", "Europe/Simferopol", "Europe/Minsk", "Asia/Yekaterinburg",
	"Asia/Omsk", "Asia/Novosibirsk", "Asia/Barnaul", "Asia/Tomsk", "Asia/Novokuznetsk", "Asia/Krasnoyarsk", "Asia/Irkutsk",
	"Asia/Chita", "Asia/Yakutsk", "Asia/Khandyga", "Asia/Vladivostok", "Asia/Ust-Nera", "Asia/Magadan", "Asia/Sakhalin",
	"Asia/Srednekolymsk", "Asia/Kamchatka", "Asia/Anadyr",
	"Russian Standard Time", "Kaliningrad Standard Time", "Russia Time Zone", "Ekaterinburg Standard Time",
	"N. Central Asia Standard Time", "North Asia Standard Time", "North Asia East Standard Time", "Yakutsk Standard Time",
	"Vladivostok Standard Time", "Magadan Standard Time", "Belarus Standard Time", "Astrakhan Standard Time",
	"Saratov Standard Time", "Volgograd Standard Time", "Altai Standard Time", "Tomsk Standard Time",
	"Transbaikal Standard Time", "Sakhalin Standard Time", "Omsk Standard Time"}

// tzProbe — подсказка про часовой пояс системы: это не утечка IP, но сервисы его видят.
func tzProbe(exit string) shield.Probe {
	z := tzName()
	ru := false
	for _, r := range ruZones {
		if strings.Contains(z, r) {
			ru = true
			break
		}
	}
	p := shield.Probe{Name: "Часовой пояс", Value: z, State: "ok"}
	if z == "" {
		p.Value, p.State = "не определил", "na"
	} else if ru && exit != "" && exit != "RU" && exit != "BY" {
		p.Value, p.State = z+" — не совпадает с выходом через "+exit+" (не утечка IP, но сервисы это видят)", "warn"
	}
	return p
}

var (
	updMu  sync.Mutex
	updVer string
	updURL string
)

// checkUpdates — раз в сутки смотрит последний релиз на GitHub; новее — говорит один раз.
func checkUpdates() {
	if shield.Version == "dev" || *testDir != "" {
		return
	}
	time.Sleep(time.Minute)
	for {
		if ver, url := latestRelease(); ver != "" && newer(ver, shield.Version) {
			updMu.Lock()
			first := updVer != ver
			updVer, updURL = ver, url
			updMu.Unlock()
			if first {
				announceUpdate(ver)
			}
		}
		time.Sleep(24 * time.Hour)
	}
}

func latestRelease() (string, string) {
	req, _ := http.NewRequest("GET", releasesAPI, nil)
	req.Header.Set("User-Agent", "ai-shield/"+shield.Version)
	req.Header.Set("Accept", "application/vnd.github+json")
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	var r struct {
		Tag string `json:"tag_name"`
		URL string `json:"html_url"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&r) != nil {
		return "", ""
	}
	return strings.TrimPrefix(r.Tag, "v"), r.URL
}

func updateURL() string {
	updMu.Lock()
	defer updMu.Unlock()
	if updURL == "" {
		return "https://github.com/iuhenio123-cloud/ai-shield/releases/latest"
	}
	return updURL
}

// pinProbe — может ли программа сходить к Claude напрямую, мимо VPN (как скрипт «IP через каждую сетевую карту»).
func pinProbe(mode shield.Mode, fw, iface string) shield.Probe {
	p := shield.Probe{Name: "Claude напрямую, мимо VPN"}
	switch {
	case fw == "pinned":
		p.Value, p.State = "закрыто: к Claude только через "+iface, "ok"
	case mode != shield.ModeOpen:
		p.Value, p.State = "закрыто: нейросети сейчас закрыты целиком", "ok"
	case fw == "unsupported" || fw == "off":
		p.Value, p.State = "не закрыто: брандмауэр недоступен", "warn"
	default:
		p.Value, p.State = "не закрыто (на этой системе пока нет привязки к VPN)", "warn"
	}
	return p
}
