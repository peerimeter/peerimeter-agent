package cli

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
)

func TestConfiguredAPIURLSuggestionsGroupNetworksByService(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	managedDir := filepath.Join(stateDir, "managed")
	for _, test := range []struct {
		networkID string
		apiURL    string
		allowHTTP bool
	}{
		{networkID: "network-a", apiURL: "https://api.example.test"},
		{networkID: "network-b", apiURL: "https://API.example.test:443/"},
		{networkID: "network-c", apiURL: "http://127.0.0.1:8080", allowHTTP: true},
	} {
		if err := secret.ReplaceProtectedText(filepath.Join(managedDir, test.networkID+".token"), "fake-token"); err != nil {
			t.Fatal(err)
		}
		if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{
			Version: 1, NetworkID: test.networkID, NodeID: "agent", APIURL: test.apiURL, AllowInsecureHTTP: test.allowHTTP,
		}); err != nil {
			t.Fatal(err)
		}
	}

	suggestions, err := configuredAPIURLSuggestions(paths.Options{ConfigDir: filepath.Join(root, "config"), StateDir: stateDir, RuntimeDir: filepath.Join(root, "runtime")})
	if err != nil {
		t.Fatal(err)
	}
	if len(suggestions) != 2 {
		t.Fatalf("configuredAPIURLSuggestions() returned %d choices, want 2: %#v", len(suggestions), suggestions)
	}
	if got, want := suggestions[0].networks, []string{"network-a", "network-b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("first suggestion networks = %#v, want %#v", got, want)
	}
	if !suggestions[1].allowInsecureHTTP || suggestions[1].apiURL != "http://127.0.0.1:8080" {
		t.Fatalf("HTTP suggestion = %#v, want saved insecure HTTP selection", suggestions[1])
	}
}

func TestAPIURLPromptSelectsSavedService(t *testing.T) {
	model := newAPIURLPromptModel([]apiURLSuggestion{{apiURL: "http://api.example.test", networks: []string{"network-a"}, allowInsecureHTTP: true}}, false)
	if model.input.CharLimit != maxAPIURLLength+1 {
		t.Fatalf("custom URL character limit = %d, want %d to detect oversized input", model.input.CharLimit, maxAPIURLLength+1)
	}
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	result := updated.(apiURLPromptModel)
	if !result.done || result.selection.apiURL != "http://api.example.test" || !result.selection.allowInsecureHTTP {
		t.Fatalf("saved service selection = %#v, want the first configured API URL", result)
	}
}

func TestAPIURLPromptRejectsOversizedCustomEntry(t *testing.T) {
	finished := apiURLPromptModel{done: true, mode: apiURLPromptText}
	finished.input.SetValue("https://" + strings.Repeat("a", maxAPIURLLength))
	if _, err := selectedAPIURL(finished); err == nil {
		t.Fatal("oversized custom API URL was accepted")
	}
}

func TestAPIURLPromptCustomEntryIsLastAndPrefilled(t *testing.T) {
	model := newAPIURLPromptModel([]apiURLSuggestion{{apiURL: "https://api.example.test", networks: []string{"network-a"}}}, false)
	customIndex := len(model.menu.Items()) - 1
	custom, ok := model.menu.Items()[customIndex].(apiURLPromptItem)
	if !ok || !custom.custom {
		t.Fatalf("last API URL choice = %#v, want custom entry", model.menu.Items()[customIndex])
	}
	model.menu.Select(customIndex)
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	result := updated.(apiURLPromptModel)
	if result.mode != apiURLPromptText || result.input.Value() != "https://" {
		t.Fatalf("custom URL entry = mode %d, value %q; want text mode prefilled with https://", result.mode, result.input.Value())
	}

	result.input.SetValue("https://custom.example.test/search?q=agent")
	updated, _ = result.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	result = updated.(apiURLPromptModel)
	if !result.done || result.input.Value() != "https://custom.example.test/search?q=agent" {
		t.Fatalf("custom URL prompt result = %#v", result)
	}
	if got, err := selectedAPIURL(result); err != nil || got.apiURL != "https://custom.example.test/search?q=agent" {
		t.Fatalf("selectedAPIURL() = %#v, %v", got, err)
	}
}

func TestAPIURLPromptRejectsClearedCustomEntry(t *testing.T) {
	model := newAPIURLPromptModel(nil, false)
	model.menu.Select(0)
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	result := updated.(apiURLPromptModel)
	result.input.SetValue("")
	updated, _ = result.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	result = updated.(apiURLPromptModel)
	if _, err := selectedAPIURL(result); err == nil {
		t.Fatal("empty custom API URL was accepted")
	}
}

func TestAPIURLPromptAndSelectStayCompactOnTallTerminal(t *testing.T) {
	apiModel := newAPIURLPromptModel(nil, false)
	if got := apiModel.menu.Height(); got != 2 {
		t.Fatalf("initial API URL menu height = %d, want 2", got)
	}
	updated, _ := apiModel.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	apiModel = updated.(apiURLPromptModel)
	if got := apiModel.menu.Height(); got != 2 {
		t.Fatalf("resized API URL menu height = %d, want 2", got)
	}

	selectModel := newSelectChoiceModel("Pick one", []selectChoice{{id: "a", title: "A", description: "first"}, {id: "b", title: "B", description: "second"}}, false)
	if got := selectModel.menu.Height(); got != 4 {
		t.Fatalf("initial select menu height = %d, want 4", got)
	}
	updated, _ = selectModel.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	selectModel = updated.(selectChoiceModel)
	if got := selectModel.menu.Height(); got != 4 {
		t.Fatalf("resized select menu height = %d, want 4", got)
	}
}
