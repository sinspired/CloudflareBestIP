// Command verinfo converts semantic versions into platform-compatible values.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var semverPattern = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$`)

func main() {
	if len(os.Args) < 3 {
		fatal("usage: verinfo numeric|ios-version|android-code <version> | gen-syso <info.json> <manifest.xml> <info-out.json> <manifest-out.xml> <version>")
	}
	var err error
	switch os.Args[1] {
	case "numeric":
		var v string
		v, err = windowsVersion(os.Args[2])
		if err == nil {
			fmt.Println(v)
		}
	case "ios-version":
		var v string
		v, err = iosVersion(os.Args[2])
		if err == nil {
			fmt.Println(v)
		}
	case "android-code":
		var v string
		v, err = androidVersionCode(os.Args[2])
		if err == nil {
			fmt.Println(v)
		}
	case "gen-syso":
		if len(os.Args) != 7 {
			fatal("gen-syso expects 5 arguments")
		}
		err = generateSysoInfo(os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6])
	default:
		fatal("unknown command %q", os.Args[1])
	}
	if err != nil {
		fatal("%v", err)
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "verinfo: "+format+"\n", args...)
	os.Exit(1)
}

type version struct {
	major, minor, patch int
	pre                 string
}

func parseVersion(value string) (version, error) {
	matches := semverPattern.FindStringSubmatch(strings.TrimSpace(value))
	if matches == nil {
		return version{}, fmt.Errorf("invalid semantic version %q (expected vMAJOR.MINOR.PATCH[-prerelease])", value)
	}
	parts := make([]int, 3)
	for i := range parts {
		n, err := strconv.Atoi(matches[i+1])
		if err != nil || n < 0 || n > 65535 {
			return version{}, fmt.Errorf("version component %q is out of range", matches[i+1])
		}
		parts[i] = n
	}
	return version{major: parts[0], minor: parts[1], patch: parts[2], pre: matches[4]}, nil
}

func preReleaseStage(pre string) int {
	if pre == "" {
		return 60000
	}
	pre = strings.ToLower(pre)
	tier := 0
	switch {
	case strings.HasPrefix(pre, "nightly") || strings.HasPrefix(pre, "dev"):
		tier = 1
	case strings.HasPrefix(pre, "alpha"):
		tier = 2
	case strings.HasPrefix(pre, "beta") || strings.HasPrefix(pre, "preview"):
		tier = 3
	case strings.HasPrefix(pre, "rc"):
		tier = 4
	}
	number := 0
	for _, part := range strings.FieldsFunc(pre, func(r rune) bool { return r == '.' || r == '-' }) {
		if n, err := strconv.Atoi(part); err == nil {
			number = n
			break
		}
	}
	if number > 999 {
		number = 999
	}
	return tier*1000 + number
}

func windowsVersion(value string) (string, error) {
	v, err := parseVersion(value)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d.%d.%d.%d", v.major, v.minor, v.patch, preReleaseStage(v.pre)), nil
}

// iosVersion returns the numeric MAJOR.MINOR.PATCH form required by iOS
// bundle version fields. SemVer prerelease/build metadata is kept in GuiVersion
// but omitted from the native bundle version.
func iosVersion(value string) (string, error) {
	v, err := parseVersion(value)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch), nil
}

func androidVersionCode(value string) (string, error) {
	v, err := parseVersion(value)
	if err != nil {
		return "", err
	}
	if v.major > 20 || v.minor > 99 || v.patch > 99 {
		return "", errors.New("Android versionCode supports major<=20, minor<=99, patch<=99")
	}
	stage := preReleaseStage(v.pre)
	if stage == 60000 {
		stage = 9000
	}
	code := v.major*100_000_000 + v.minor*1_000_000 + v.patch*10_000 + stage
	if code < 1 {
		code = 1
	}
	return strconv.Itoa(code), nil
}

func generateSysoInfo(infoIn, manifestIn, infoOut, manifestOut, value string) error {
	numeric, err := windowsVersion(value)
	if err != nil {
		return err
	}
	display := strings.TrimPrefix(strings.TrimSpace(value), "v")
	if display == "" {
		return errors.New("empty display version")
	}

	data, err := os.ReadFile(infoIn)
	if err != nil {
		return err
	}
	var info map[string]any
	if err := json.Unmarshal(data, &info); err != nil {
		return fmt.Errorf("parse %s: %w", infoIn, err)
	}
	fixed, ok := info["fixed"].(map[string]any)
	if !ok {
		fixed = map[string]any{}
		info["fixed"] = fixed
	}
	fixed["file_version"], fixed["product_version"] = numeric, numeric
	locales, _ := info["info"].(map[string]any)
	for _, locale := range locales {
		if fields, ok := locale.(map[string]any); ok {
			fields["FileVersion"], fields["ProductVersion"] = display, display
		}
	}
	encoded, err := json.MarshalIndent(info, "", "\t")
	if err != nil {
		return err
	}
	if err := os.WriteFile(infoOut, append(encoded, '\n'), 0644); err != nil {
		return err
	}

	manifest, err := os.ReadFile(manifestIn)
	if err != nil {
		return err
	}
	manifestText := string(manifest)
	rootIdentity := regexp.MustCompile(`(<assemblyIdentity[^>]*name="com\.sinspired\.cloudflarebestip"[^>]*version=")[^"]*(")`)
	if !rootIdentity.MatchString(manifestText) {
		return errors.New("application assemblyIdentity not found in manifest")
	}
	manifestText = rootIdentity.ReplaceAllString(manifestText, "${1}"+numeric+"${2}")
	return os.WriteFile(manifestOut, []byte(manifestText), 0644)
}
