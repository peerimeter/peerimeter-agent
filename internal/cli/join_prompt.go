package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"charm.land/bubbles/v2/list"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"golang.org/x/term"

	"github.com/peerimeter/peerimeter-agent/internal/paths"
)

const maxAPIURLLength = 4096

type apiURLSuggestion struct {
	apiURL            string
	networks          []string
	allowInsecureHTTP bool
}

type apiURLSelection struct {
	apiURL            string
	allowInsecureHTTP bool
}

type apiURLPromptItem struct {
	title       string
	description string
	selection   apiURLSelection
	custom      bool
}

func (item apiURLPromptItem) FilterValue() string { return item.title }
func (item apiURLPromptItem) Title() string       { return item.title }
func (item apiURLPromptItem) Description() string { return item.description }

type apiURLPromptMode uint8

const (
	apiURLPromptSelect apiURLPromptMode = iota
	apiURLPromptText
)

type apiURLPromptModel struct {
	menu      list.Model
	input     textinput.Model
	mode      apiURLPromptMode
	selection apiURLSelection
	done      bool
	cancelled bool
}

func configuredAPIURLSuggestions(options paths.Options) ([]apiURLSuggestion, error) {
	layout, err := paths.Resolve(options)
	if err != nil {
		return nil, err
	}
	networkIDs, err := managedNetworkIDs(layout.StateDir)
	if err != nil {
		return nil, err
	}

	var suggestions []apiURLSuggestion
	for _, networkID := range networkIDs {
		metadata, err := readManagedNetworkMetadata(layout.StateDir, networkID)
		if err != nil {
			continue
		}
		apiURL, err := validateServiceAPIURL(metadata.APIURL, metadata.AllowInsecureHTTP)
		if err != nil {
			continue
		}
		appendAPIURLSuggestion(&suggestions, apiURL, networkID, metadata.AllowInsecureHTTP)
	}
	return suggestions, nil
}

func appendAPIURLSuggestion(suggestions *[]apiURLSuggestion, apiURL, networkID string, allowInsecureHTTP bool) {
	for index := range *suggestions {
		suggestion := &(*suggestions)[index]
		if suggestion.allowInsecureHTTP == allowInsecureHTTP && sameServiceEndpoint(suggestion.apiURL, apiURL) {
			suggestion.networks = append(suggestion.networks, networkID)
			return
		}
	}
	*suggestions = append(*suggestions, apiURLSuggestion{apiURL: apiURL, networks: []string{networkID}, allowInsecureHTTP: allowInsecureHTTP})
}

func promptAPIURL(reader io.Reader, output io.Writer, suggestions []apiURLSuggestion, color bool) (apiURLSelection, error) {
	inputFile, inputIsFile := reader.(*os.File)
	outputFile, outputIsFile := output.(*os.File)
	if inputIsFile && outputIsFile && term.IsTerminal(int(inputFile.Fd())) && term.IsTerminal(int(outputFile.Fd())) {
		return promptAPIURLTUI(reader, output, suggestions, color)
	}
	return promptAPIURLLine(reader, output)
}

func promptAPIURLLine(reader io.Reader, output io.Writer) (apiURLSelection, error) {
	if _, err := fmt.Fprint(output, "Peerimeter API URL: "); err != nil {
		return apiURLSelection{}, fmt.Errorf("display API URL prompt: %w", err)
	}
	line, err := bufio.NewReaderSize(io.LimitReader(reader, maxAPIURLLength+1), maxAPIURLLength+1).ReadString('\n')
	if len(line) > maxAPIURLLength {
		return apiURLSelection{}, errors.New("service API URL is too long")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return apiURLSelection{}, errors.New("could not read service API URL")
	}
	apiURL := strings.TrimSpace(line)
	if apiURL == "" {
		return apiURLSelection{}, errors.New("service API URL is required; pass --api-url to continue")
	}
	return apiURLSelection{apiURL: apiURL}, nil
}

func promptAPIURLTUI(reader io.Reader, output io.Writer, suggestions []apiURLSuggestion, color bool) (apiURLSelection, error) {
	model := newAPIURLPromptModel(suggestions, color)
	result, err := tea.NewProgram(model, tea.WithInput(reader), tea.WithOutput(output)).Run()
	if err != nil {
		return apiURLSelection{}, fmt.Errorf("show API URL selector: %w", err)
	}
	finished, ok := result.(apiURLPromptModel)
	if !ok {
		return apiURLSelection{}, errors.New("API URL selection was interrupted")
	}
	return selectedAPIURL(finished)
}

func selectedAPIURL(finished apiURLPromptModel) (apiURLSelection, error) {
	if !finished.done {
		return apiURLSelection{}, errors.New("API URL selection was interrupted")
	}
	if finished.cancelled {
		return apiURLSelection{}, errors.New("API URL selection canceled")
	}
	if finished.mode == apiURLPromptText {
		finished.selection.apiURL = strings.TrimSpace(finished.input.Value())
	}
	if finished.selection.apiURL == "" {
		return apiURLSelection{}, errors.New("service API URL is required; pass --api-url to continue")
	}
	if len(finished.selection.apiURL) > maxAPIURLLength {
		return apiURLSelection{}, errors.New("service API URL is too long")
	}
	return finished.selection, nil
}

func newAPIURLPromptModel(suggestions []apiURLSuggestion, color bool) apiURLPromptModel {
	items := make([]list.Item, 0, len(suggestions)+1)
	for _, suggestion := range suggestions {
		items = append(items, apiURLPromptItem{
			title:       suggestion.apiURL,
			description: "Configured for: " + strings.Join(suggestion.networks, ", "),
			selection:   apiURLSelection{apiURL: suggestion.apiURL, allowInsecureHTTP: suggestion.allowInsecureHTTP},
		})
	}
	customTitle := "Enter a different API URL"
	if len(suggestions) == 0 {
		customTitle = "Enter API URL"
	}
	items = append(items, apiURLPromptItem{title: customTitle, description: "https:// is prefilled", custom: true})

	delegate := list.NewDefaultDelegate()
	delegate.ShowDescription = true
	delegate.SetSpacing(0)
	if !color {
		delegate.Styles = list.DefaultItemStyles{
			NormalTitle:   lipgloss.NewStyle().Padding(0, 0, 0, 2),
			NormalDesc:    lipgloss.NewStyle().Padding(0, 0, 0, 2),
			SelectedTitle: lipgloss.NewStyle().Border(lipgloss.NormalBorder(), false, false, false, true).Padding(0, 0, 0, 1),
			SelectedDesc:  lipgloss.NewStyle().Border(lipgloss.NormalBorder(), false, false, false, true).Padding(0, 0, 0, 1),
			DimmedTitle:   lipgloss.NewStyle().Padding(0, 0, 0, 2),
			DimmedDesc:    lipgloss.NewStyle().Padding(0, 0, 0, 2),
		}
	}
	menu := list.New(items, delegate, 80, menuHeightForItems(len(items), 12))
	menu.SetShowTitle(false)
	menu.SetShowFilter(false)
	menu.SetShowHelp(false)
	menu.SetShowPagination(false)
	menu.SetShowStatusBar(false)
	menu.SetFilteringEnabled(false)
	if color {
		menu.Styles = list.DefaultStyles(true)
	} else {
		menu.Styles = list.Styles{}
	}

	input := textinput.New()
	input.Prompt = ""
	input.CharLimit = maxAPIURLLength + 1
	input.SetValue("https://")
	input.CursorEnd()
	if !color {
		input.SetStyles(textinput.Styles{})
	}
	return apiURLPromptModel{menu: menu, input: input}
}

func (model apiURLPromptModel) Init() tea.Cmd { return nil }

func (model apiURLPromptModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	if size, ok := message.(tea.WindowSizeMsg); ok {
		width := size.Width
		if width < 20 {
			width = 20
		}
		height := menuHeightForItems(len(model.menu.Items()), size.Height-4)
		model.menu.SetSize(width, height)
		return model, nil
	}
	key, ok := message.(tea.KeyPressMsg)
	if !ok {
		if model.mode == apiURLPromptSelect {
			var command tea.Cmd
			model.menu, command = model.menu.Update(message)
			return model, command
		}
		var command tea.Cmd
		model.input, command = model.input.Update(message)
		return model, command
	}
	if key.String() == "ctrl+c" {
		model.done, model.cancelled = true, true
		return model, tea.Quit
	}
	if model.mode == apiURLPromptText {
		if key.String() == "esc" {
			model.done, model.cancelled = true, true
			return model, tea.Quit
		}
		if key.String() == "enter" {
			model.done = true
			return model, tea.Quit
		}
		var command tea.Cmd
		model.input, command = model.input.Update(message)
		return model, command
	}
	switch key.String() {
	case "enter":
		item, ok := model.menu.SelectedItem().(apiURLPromptItem)
		if !ok {
			model.done, model.cancelled = true, true
			return model, tea.Quit
		}
		if item.custom {
			model.mode = apiURLPromptText
			return model, model.input.Focus()
		}
		model.selection = item.selection
		model.done = true
		return model, tea.Quit
	case "esc", "q":
		model.done, model.cancelled = true, true
		return model, tea.Quit
	default:
		var command tea.Cmd
		model.menu, command = model.menu.Update(message)
		return model, command
	}
}

func (model apiURLPromptModel) View() tea.View {
	if model.mode == apiURLPromptText {
		return tea.NewView("Enter Peerimeter API URL\n\n" + model.input.View() + "\n\nenter continue · esc cancel")
	}
	return tea.NewView("Choose Peerimeter API service\n\n" + model.menu.View() + "\nenter select · esc cancel")
}
