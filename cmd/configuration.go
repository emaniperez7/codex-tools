package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// The zero-argument panel profile never inherits settings from an unrelated
// installation or launcher. Environment configuration requires explicit opt-in;
// explicit CLI choices take precedence over supported configuration values.
func configureStartup(command *cobra.Command) error {
	explicit := make(map[string]string)
	command.Flags().Visit(func(flag *pflag.Flag) { explicit[flag.Name] = flag.Value.String() })
	useEnvironment, _ := command.Flags().GetBool("use-env")
	if useEnvironment {
		loadFromEnv()
	}
	if path, ok := explicit["config"]; ok {
		flags.ConfigFile = path
	}
	if path := flags.ConfigFile; path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read explicit configuration: %w", err)
		}
		if err = json.Unmarshal(data, flags); err != nil {
			return fmt.Errorf("parse explicit configuration: %w", err)
		}
		flags.ConfigFile = path
	}
	for name, value := range explicit {
		if err := command.Flags().Set(name, value); err != nil {
			return fmt.Errorf("apply explicit --%s: %w", name, err)
		}
	}
	return nil
}

func startupConfigurationMode(command *cobra.Command) string {
	if swarmStateDir != "" {
		return "swarm-node"
	}
	if flags.ConfigFile != "" {
		return "config-file"
	}
	if enabled, _ := command.Flags().GetBool("use-env"); enabled {
		return "environment"
	}
	if command.Flags().NFlag() > 0 {
		return "command-line"
	}
	return "built-in"
}
