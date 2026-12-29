package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"golang.org/x/term"
)

func menuHeightForItems(count, maxHeight int) int {
	height := count * 2
	if maxHeight > 0 && height > maxHeight {
		height = maxHeight
	}
	if height < 2 {
		height = 2
	}
	return height
}

func isInteractiveTerminalIO(reader io.Reader, output io.Writer) bool {
	inFile, inOK := reader.(*os.File)
	outFile, outOK := output.(*os.File)
	return inOK && outOK && term.IsTerminal(int(inFile.Fd())) && term.IsTerminal(int(outFile.Fd()))
}

type selectChoice struct {
	id          string
	title       string
	description string
}

type selectChoiceItem struct {
	choice selectChoice
}

func (item selectChoiceItem) FilterValue() string { return item.choice.title }
func (item selectChoiceItem) Title() string       { return item.choice.title }
func (item selectChoiceItem) Description() string { return item.choice.description }

type selectChoiceModel struct {
	heading   string
	menu      list.Model
	selected  string
	done      bool
	cancelled bool
}

func newSelectChoiceModel(heading string, choices []selectChoice, color bool) selectChoiceModel {
	items := make([]list.Item, len(choices))
	for index, choice := range choices {
		items[index] = selectChoiceItem{choice: choice}
	}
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
	height := menuHeightForItems(len(choices), 12)
	menu := list.New(items, delegate, 80, height)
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
	return selectChoiceModel{heading: heading, menu: menu}
}

func (model selectChoiceModel) Init() tea.Cmd { return nil }

func (model selectChoiceModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	if size, ok := message.(tea.WindowSizeMsg); ok {
		width := size.Width
		if width < 20 {
			width = 20
		}
		// Reserve rows for heading, blank line, and footer, and avoid padding
		// short menus with empty lines up to the full terminal height.
		height := menuHeightForItems(len(model.menu.Items()), size.Height-4)
		model.menu.SetSize(width, height)
		return model, nil
	}
	key, ok := message.(tea.KeyPressMsg)
	if !ok {
		var command tea.Cmd
		model.menu, command = model.menu.Update(message)
		return model, command
	}
	switch key.String() {
	case "ctrl+c", "esc", "q":
		model.done, model.cancelled = true, true
		return model, tea.Quit
	case "enter":
		item, ok := model.menu.SelectedItem().(selectChoiceItem)
		if !ok {
			model.done, model.cancelled = true, true
			return model, tea.Quit
		}
		model.selected = item.choice.id
		model.done = true
		return model, tea.Quit
	default:
		var command tea.Cmd
		model.menu, command = model.menu.Update(message)
		return model, command
	}
}

func (model selectChoiceModel) View() tea.View {
	return tea.NewView(model.heading + "\n\n" + model.menu.View() + "\nenter select · esc cancel")
}

func promptSelectChoice(reader io.Reader, output io.Writer, heading string, choices []selectChoice, color bool) (string, error) {
	if !isInteractiveTerminalIO(reader, output) {
		return "", errors.New("interactive terminal is required for selection")
	}
	if len(choices) == 0 {
		return "", errors.New("no selection choices available")
	}
	model := newSelectChoiceModel(heading, choices, color)
	result, err := tea.NewProgram(model, tea.WithInput(reader), tea.WithOutput(output)).Run()
	if err != nil {
		return "", fmt.Errorf("show selection menu: %w", err)
	}
	finished, ok := result.(selectChoiceModel)
	if !ok || !finished.done {
		return "", errors.New("selection was interrupted")
	}
	if finished.cancelled {
		return "", errors.New("selection canceled")
	}
	return finished.selected, nil
}
