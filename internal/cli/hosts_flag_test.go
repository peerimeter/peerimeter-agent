package cli

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestRunAndDaemonManageHostsDefaultsOnAndCanBeDisabled(t *testing.T) {
	for _, test := range []struct {
		name string
		flag string
		cmd  func() *cobra.Command
	}{
		{name: "run", flag: "manage-hosts", cmd: func() *cobra.Command { return newRunCommand(&application{}) }},
		{name: "daemon", flag: "manage-hosts", cmd: func() *cobra.Command { return newDaemonCommand(&application{}) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := test.cmd()
			flag := command.Flags().Lookup(test.flag)
			if flag == nil || flag.DefValue != "true" {
				t.Fatalf("--%s default = %v, want true", test.flag, flag)
			}
			if err := command.Flags().Parse([]string{"--manage-hosts=false"}); err != nil {
				t.Fatal(err)
			}
			got, err := command.Flags().GetBool(test.flag)
			if err != nil || got {
				t.Fatalf("--%s=false value = %t, %v; want false", test.flag, got, err)
			}
		})
	}
}
