package web

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Kleavox/krynodes/agent/internal/docker"
)

const (
	maxEmails = 16
	maxHost   = 253
	maxSealed = 4096
)

var (
	portText    = regexp.MustCompile(`^[1-9]\d{0,4}$`)
	tunnelText  = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	accountText = regexp.MustCompile(`^[0-9a-f]{32}$`)
	sealedText  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	teamText    = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	audText     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	emailText   = regexp.MustCompile(`^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}$`)
	hostText    = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

func ArgsValid(action string, args map[string]string) bool {
	switch action {
	case "close":
		return len(args) == 0
	case "open":
	default:
		return false
	}
	rules := map[string]func(string) bool{
		"project":     func(text string) bool { return docker.ValidTarget("stack", text) },
		"service":     docker.ServiceName.MatchString,
		"port":        portValid,
		"tunnel":      tunnelText.MatchString,
		"account":     accountText.MatchString,
		"credentials": func(text string) bool { return len(text) <= maxSealed && sealedText.MatchString(text) },
		"mode":        func(text string) bool { return text == "allow" || text == "everyone" },
	}
	if args["mode"] == "allow" {
		rules["team"], rules["aud"], rules["emails"] = teamText.MatchString, audText.MatchString, emailsValid
	}
	for key := range rules {
		if _, given := args[key]; !given {
			return false
		}
	}
	for key, value := range args {
		if check, known := rules[key]; !known || !check(value) {
			return false
		}
	}
	return true
}

func portValid(text string) bool {
	number, err := strconv.Atoi(text)
	return portText.MatchString(text) && err == nil && number <= 65535
}

func emailsValid(text string) bool {
	list := strings.Split(text, ",")
	for index, email := range list {
		if !emailText.MatchString(email) || slices.Contains(list[:index], email) {
			return false
		}
	}
	return len(list) <= maxEmails
}

func hostValid(host string) bool {
	return len(host) <= maxHost && hostText.MatchString(host)
}
