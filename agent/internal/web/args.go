package web

import (
	"strings"

	"github.com/Kleavox/krynodes/agent/internal/argcheck"
	"github.com/Kleavox/krynodes/agent/internal/docker"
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
		"tunnel":      argcheck.UUID,
		"account":     argcheck.Account,
		"credentials": argcheck.Credentials,
		"mode":        func(text string) bool { return text == "allow" || text == "everyone" },
	}
	if args["mode"] == "allow" {
		rules["team"], rules["aud"], rules["emails"] = argcheck.Team, argcheck.Hash, emailsValid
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
	_, ok := argcheck.Port(text)
	return ok
}

func emailsValid(text string) bool {
	return argcheck.Emails(strings.Split(text, ","))
}
