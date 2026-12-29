package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
)

const leavePromptDescription = "Select networks to remove."
const leavePromptHelpNavigation = "↑/↓ move  ·  space toggle"
const leavePromptHelpAction = "enter continue  ·  esc cancel"

func selectNetworksToLeave(ctx context.Context, in io.Reader, out io.Writer, dirs paths.Options, localOnly, color bool) ([]string, error) {
	installstate.TrustSudoUserForRun()
	secret.TrustSudoUser()
	layout, err := paths.Resolve(dirs)
	if err != nil {
		return nil, err
	}
	networkIDs, err := leaveNetworkIDs(layout.StateDir, localOnly)
	if err != nil {
		return nil, err
	}
	if len(networkIDs) == 0 {
		return nil, errors.New("no joined networks found")
	}
	title := "Select networks to leave"
	if localOnly {
		title = "Select networks to leave locally"
	}
	model := leavePromptModel{
		title: title, networkIDs: networkIDs, selected: make([]bool, len(networkIDs)),
		rows: 10, width: 80, color: color,
	}
	result, err := tea.NewProgram(model, tea.WithContext(ctx), tea.WithInput(in), tea.WithOutput(out)).Run()
	if err != nil {
		return nil, fmt.Errorf("show network selector: %w", err)
	}
	finished := result.(leavePromptModel)
	if !finished.confirmed {
		return nil, nil
	}
	var selected []string
	for index, id := range finished.networkIDs {
		if finished.selected[index] {
			selected = append(selected, id)
		}
	}
	return selected, nil
}

func leaveNetworkIDs(stateDir string, localOnly bool) ([]string, error) {
	managedDir := filepath.Join(stateDir, "managed")
	if err := installstate.CheckDirectory(managedDir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(managedDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, managedNetworkDirectoryError(managedDir, err)
	}
	ids := make(map[string]bool)
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		if localOnly {
			if id, ok := localOnlyRecoveryNetworkID(managedDir, entry.Name()); ok {
				ids[id] = true
			}
		}
		extension := filepath.Ext(entry.Name())
		id := strings.TrimSuffix(entry.Name(), extension)
		if !config.ValidIdentifier(id) {
			continue
		}
		switch extension {
		case ".token":
			ids[id] = true
		case ".yaml":
			// A browser credential can be revoked while the local enrollment remains.
			if _, err := readManagedNetworkMetadata(stateDir, id); err == nil {
				ids[id] = true
			}
		}
	}
	networks := make([]string, 0, len(ids))
	for id := range ids {
		networks = append(networks, id)
	}
	slices.Sort(networks)
	return networks, nil
}

func localOnlyRecoveryNetworkID(managedDir, filename string) (string, bool) {
	for _, suffix := range []string{".revoke", ".leave-state", ".leave.yaml"} {
		if !strings.HasSuffix(filename, suffix) {
			continue
		}
		networkID := strings.TrimSuffix(filename, suffix)
		if !config.ValidIdentifier(networkID) {
			return "", false
		}
		if suffix == ".revoke" {
			return networkID, true
		}
		if suffix == ".leave.yaml" {
			return networkID, isLegacyCleanupMarkerEntry(managedDir, filename)
		}
		marker, exists, err := readLegacyCleanupMarker(filepath.Join(managedDir, filename))
		return networkID, err == nil && exists && marker.NetworkID == networkID
	}
	return "", false
}

type leavePromptModel struct {
	title      string
	networkIDs []string
	selected   []bool
	count      int
	cursor     int
	rows       int
	width      int
	height     int
	color      bool
	closed     bool
	confirmed  bool
}

func (m leavePromptModel) Init() tea.Cmd { return nil }

func (m leavePromptModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.closed {
		return m, nil
	}
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.resize(msg.Width, msg.Height)
	case tea.KeyPressMsg:
		switch msg.String() {
		case "esc", "ctrl+c", "q":
			m.closed = true
			return m, tea.Quit
		case "up", "k":
			m.cursor = max(0, m.cursor-1)
		case "down", "j":
			m.cursor = min(len(m.networkIDs)-1, m.cursor+1)
		case "space":
			m.selected[m.cursor] = !m.selected[m.cursor]
			if m.selected[m.cursor] {
				m.count++
			} else {
				m.count--
			}
		case "enter":
			if m.count > 0 {
				m.closed, m.confirmed = true, true
				return m, tea.Quit
			}
		}
		m.resize(m.width, m.height)
	}
	return m, nil
}

func (m leavePromptModel) View() tea.View {
	if m.closed {
		return tea.NewView("")
	}
	accent, muted := lipgloss.Color("63"), lipgloss.Color("245")
	titleStyle, selectedStyle, mutedStyle := lipgloss.NewStyle(), lipgloss.NewStyle(), lipgloss.NewStyle()
	if m.color {
		titleStyle = titleStyle.Bold(true).Foreground(accent)
		selectedStyle = selectedStyle.Foreground(lipgloss.Color("42")).Bold(true)
		mutedStyle = mutedStyle.Foreground(muted)
	} else {
		accent, muted = nil, nil
	}
	innerWidth := max(1, m.width-6)
	rowStyle := lipgloss.NewStyle().Width(innerWidth)
	var view strings.Builder
	fmt.Fprintln(&view, titleStyle.Render(m.title))
	fmt.Fprintln(&view, mutedStyle.Render(leavePromptDescription))
	fmt.Fprintln(&view)
	start := m.cursor / m.rows * m.rows
	end := min(start+m.rows, len(m.networkIDs))
	for index := start; index < end; index++ {
		cursor, mark := "  ", "○"
		if index == m.cursor {
			cursor = "› "
		}
		if m.selected[index] {
			mark = "✓"
		}
		availableIDWidth := max(1, innerWidth-7)
		label := fmt.Sprintf("%s  %s  %s", cursor, mark, truncateLeaveNetworkID(m.networkIDs[index], availableIDWidth))
		if index == m.cursor {
			label = titleStyle.Render(label)
		} else if m.selected[index] {
			label = selectedStyle.Render(label)
		}
		fmt.Fprintln(&view, rowStyle.Render(label))
	}
	fmt.Fprintf(&view, "\nCurrent network: %s\n", m.networkIDs[m.cursor])
	fmt.Fprintf(&view, "\n%d selected", m.count)
	if len(m.networkIDs) > m.rows {
		fmt.Fprintf(&view, " · %d–%d of %d", start+1, end, len(m.networkIDs))
	}
	fmt.Fprintln(&view)
	fmt.Fprintln(&view, mutedStyle.Render(leavePromptHelpNavigation))
	fmt.Fprintln(&view, mutedStyle.Render(leavePromptHelpAction))
	frame := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(accent).Padding(1, 2).Width(m.width)
	return tea.NewView(frame.Render(strings.TrimSuffix(view.String(), "\n")))
}

func (m *leavePromptModel) resize(width, height int) {
	if height <= 0 {
		return
	}
	m.width = max(20, min(80, width))
	m.height = height
	innerWidth := max(1, m.width-6)
	status := fmt.Sprintf("%d selected", len(m.networkIDs))
	if len(m.networkIDs) > 1 {
		status = fmt.Sprintf("%d selected · 1–%d of %d", len(m.networkIDs), min(10, len(m.networkIDs)), len(m.networkIDs))
	}
	focus := "Current network: " + m.networkIDs[m.cursor]
	fixedRows := wrappedPromptLines(m.title, innerWidth) + wrappedPromptLines(leavePromptDescription, innerWidth) + 1
	fixedRows += wrappedPromptLines(focus, innerWidth) + 1 + wrappedPromptLines(status, innerWidth)
	fixedRows += wrappedPromptLines(leavePromptHelpNavigation, innerWidth) + wrappedPromptLines(leavePromptHelpAction, innerWidth) + 5
	m.rows = max(1, min(10, height-fixedRows))
}

func wrappedPromptLines(text string, width int) int {
	return strings.Count(lipgloss.Wrap(text, width, ""), "\n") + 1
}

func truncateLeaveNetworkID(networkID string, width int) string {
	if len(networkID) <= width {
		return networkID
	}
	if width == 1 {
		return "…"
	}
	return networkID[:width-1] + "…"
}
