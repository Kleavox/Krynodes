package argcheck

import (
	"regexp"
	"slices"
	"strconv"
)

const (
	maxHost        = 253
	maxCredentials = 4096
	maxEmails      = 16
)

var (
	uuidText        = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	hashText        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	accountText     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	credentialsText = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	teamText        = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	hostText        = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	portText        = regexp.MustCompile(`^[1-9]\d{0,4}$`)
	emailText       = regexp.MustCompile(`^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}$`)
)

func UUID(text string) bool { return uuidText.MatchString(text) }

func Hash(text string) bool { return hashText.MatchString(text) }

func Account(text string) bool { return accountText.MatchString(text) }

func Team(text string) bool { return teamText.MatchString(text) }

func Credentials(text string) bool {
	return len(text) <= maxCredentials && credentialsText.MatchString(text)
}

func Host(text string) bool { return len(text) <= maxHost && hostText.MatchString(text) }

func Port(text string) (int, bool) {
	number, err := strconv.Atoi(text)
	return number, portText.MatchString(text) && err == nil && number <= 65535
}

func Emails(list []string) bool {
	for index, email := range list {
		if !emailText.MatchString(email) || slices.Contains(list[:index], email) {
			return false
		}
	}
	return len(list) >= 1 && len(list) <= maxEmails
}
