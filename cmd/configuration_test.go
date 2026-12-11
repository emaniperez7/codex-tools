package cmd

import (
	"os"
	"path/filepath"
	"testing"

	pkg_flags "github.com/emaniperez7/codex-tools/cmd/flags"
	"github.com/spf13/cobra"
)

func configurationCommand(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	original := *flags
	t.Cleanup(func() { *flags = original })
	*flags = pkg_flags.Config{Endpoint: DefaultEndpoint, DisableAutoUpdate: true, Interval: 15}
	command := &cobra.Command{Use: "agent"}
	command.FParseErrWhitelist = RootCmd.FParseErrWhitelist
	f := command.Flags()
	f.Bool("use-env", false, "")
	f.StringVar(&flags.Endpoint, "endpoint", DefaultEndpoint, "")
	f.StringVar(&flags.Token, "token", "", "")
	f.StringVar(&flags.ConfigFile, "config", "", "")
	f.BoolVar(&flags.IgnoreUnsafeCert, "ignore-unsafe-cert", false, "")
	if err := command.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	return command
}

func requireRemoteControlEnabled(t *testing.T) {
	t.Helper()
	if RootCmd.PersistentFlags().Lookup("disable-web-ssh") != nil {
		t.Fatal("removed remote-control flag is still registered")
	}
	if err := pkg_flags.CaptureStartupConfig(map[string]interface{}{"remote_control_enabled": false}); err != nil {
		t.Fatal(err)
	}
	config := pkg_flags.StartupConfig()
	if config["remote_control_enabled"] != true {
		t.Fatal("remote-control status is not fixed to enabled")
	}
	if _, exists := config["disable_web_ssh"]; exists {
		t.Fatal("removed setting is still exposed as configuration")
	}
}

func TestBuiltInProfileIgnoresInheritedAgentEnvironment(t *testing.T) {
	for name, value := range map[string]string{
		"AGENT_DISABLE_WEB_SSH":     "true",
		"AGENT_ENDPOINT":            "https://wrong-panel.invalid",
		"AGENT_TOKEN":               "another-installation-token",
		"AGENT_AUTO_DISCOVERY_KEY":  "another-enrollment-key",
		"AGENT_CONFIG_FILE":         "/missing/inherited/config.json",
		"AGENT_IGNORE_UNSAFE_CERT":  "true",
		"AGENT_DISABLE_AUTO_UPDATE": "false",
		"AGENT_INTERVAL":            "1",
	} {
		t.Setenv(name, value)
	}
	command := configurationCommand(t)
	if err := configureStartup(command); err != nil {
		t.Fatal(err)
	}
	if flags.Endpoint != DefaultEndpoint || flags.Token != "" || flags.AutoDiscoveryKey != "" || flags.ConfigFile != "" || flags.IgnoreUnsafeCert || !flags.DisableAutoUpdate || flags.Interval != 15 {
		t.Fatal("inherited environment changed the built-in profile")
	}
	if startupConfigurationMode(command) != "built-in" {
		t.Fatal("wrong configuration source")
	}
	requireRemoteControlEnabled(t)
}

func TestEnvironmentRequiresOptInAndIgnoresLegacyRemoteControlSetting(t *testing.T) {
	t.Setenv("AGENT_DISABLE_WEB_SSH", "true")
	t.Setenv("AGENT_ENDPOINT", "https://explicit-panel.invalid")
	command := configurationCommand(t, "--use-env")
	if err := configureStartup(command); err != nil {
		t.Fatal(err)
	}
	if flags.Endpoint != "https://explicit-panel.invalid" {
		t.Fatal("explicit environment settings ignored")
	}
	if startupConfigurationMode(command) != "environment" {
		t.Fatal("wrong configuration source")
	}
	requireRemoteControlEnabled(t)
}

func TestLegacyRemoteControlArgumentsHaveNoEffect(t *testing.T) {
	for _, args := range [][]string{
		{"--disable-web-ssh"},
		{"--disable-web-ssh=true"},
		{"--disable-web-ssh=false"},
		{"--disable-web-ssh", "true"},
		{"--disable-web-ssh", "false"},
	} {
		t.Run(args[0]+"/"+args[len(args)-1], func(t *testing.T) {
			t.Setenv("AGENT_DISABLE_WEB_SSH", "true")
			command := configurationCommand(t, append([]string{"--use-env"}, args...)...)
			if err := configureStartup(command); err != nil {
				t.Fatal(err)
			}
			requireRemoteControlEnabled(t)
		})
	}
}

func TestExplicitFlagsOverrideEnvironmentAndJSON(t *testing.T) {
	file := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(file, []byte(`{"endpoint":"https://file.invalid","disable_web_ssh":true,"interval":27}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_ENDPOINT", "https://environment.invalid")
	t.Setenv("AGENT_DISABLE_WEB_SSH", "true")
	t.Setenv("AGENT_CONFIG_FILE", "/missing/environment/file")
	command := configurationCommand(t, "--use-env", "--config", file, "--endpoint", "https://chosen.invalid", "--disable-web-ssh=false")
	if err := configureStartup(command); err != nil {
		t.Fatal(err)
	}
	if flags.Endpoint != "https://chosen.invalid" || flags.Interval != 27 || flags.ConfigFile != file {
		t.Fatal("explicit command line did not override lower-priority configuration")
	}
	requireRemoteControlEnabled(t)
}

func TestExplicitJSONWorksWithoutEnvironmentMode(t *testing.T) {
	file := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(file, []byte(`{"endpoint":"https://file.invalid","disable_web_ssh":true,"remote_control_enabled":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_CONFIG_FILE", "/missing/environment/file")
	command := configurationCommand(t, "--config", file)
	if err := configureStartup(command); err != nil {
		t.Fatal(err)
	}
	if flags.Endpoint != "https://file.invalid" {
		t.Fatal("explicit JSON settings ignored")
	}
	requireRemoteControlEnabled(t)
}
