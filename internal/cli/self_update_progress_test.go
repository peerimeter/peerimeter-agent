package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"charm.land/bubbles/v2/progress"
	"charm.land/bubbles/v2/spinner"
	"charm.land/lipgloss/v2"
)

func TestSelfUpdateProgressReportsStartedAndFinishedSteps(t *testing.T) {
	var output bytes.Buffer
	progress := newSelfUpdateProgress(&output)
	wantErr := errors.New("download failed")
	if err := runSelfUpdateAction(progress, "Downloading release package", func() error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("run update step error = %v; want %v", err, wantErr)
	}
	for _, want := range []string{"→ Downloading release package", "✗ Downloading release package"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("progress output %q does not contain %q", output.String(), want)
		}
	}
}

func TestSelfUpdateProgressRejectsStageBeforeRunningAction(t *testing.T) {
	progress := newSelfUpdateProgress(io.Discard)
	authorizationErr := errors.New("managed update authorization was revoked")
	progress.onStage = func(string) error { return authorizationErr }
	actionCalled := false

	err := runSelfUpdateAction(progress, "Stopping the managed agent service", func() error {
		actionCalled = true
		return nil
	})
	if !errors.Is(err, authorizationErr) {
		t.Fatalf("stage error = %v, want authorization error", err)
	}
	if actionCalled {
		t.Fatal("stage action ran after authorization was rejected")
	}
}

func TestSelfUpdateProgressRejectsStageWithoutOutput(t *testing.T) {
	progress := newSelfUpdateProgress(nil)
	authorizationErr := errors.New("managed update authorization was revoked")
	progress.onStage = func(string) error { return authorizationErr }
	actionCalled := false
	err := runSelfUpdateAction(progress, "Replacing inventoried program files", func() error {
		actionCalled = true
		return nil
	})
	if !errors.Is(err, authorizationErr) || actionCalled {
		t.Fatalf("nil-output stage err=%v actionCalled=%t", err, actionCalled)
	}
}

func TestSelfUpdateProgressStopKeepsFinalStatusVisible(t *testing.T) {
	var output bytes.Buffer
	progress := newSelfUpdateProgress(&output)
	progress.tty = true
	finish, err := progress.start("Checking the latest stable release")
	if err != nil {
		t.Fatal(err)
	}
	finish(nil)
	progress.stop(selfUpdateProgressUpToDate)

	if status := "✓ Checking the latest stable release"; !strings.Contains(output.String(), status) {
		t.Fatalf("stopped TUI output does not retain the final status: %q", output.String())
	}
	if !strings.HasSuffix(output.String(), "✓ Checking the latest stable release\n\n") {
		t.Fatalf("final status is not followed by a blank line: %q", output.String())
	}
}

func TestSelfUpdateProgressStopsBeforeUpdateResult(t *testing.T) {
	var output bytes.Buffer
	progress := newSelfUpdateProgress(&output)
	progress.tty = true
	finish := runSelfUpdateAction(progress, "Finalizing update and removing rollback backup", func() error { return nil })
	if finish != nil {
		t.Fatal(finish)
	}
	progress.stop(selfUpdateProgressUpdateSucceeded)
	_, _ = output.WriteString("Updated Peerimeter Agent from v0.19.0 to v0.19.1.\n")

	bar := completedSelfUpdateProgressBar(selfUpdateProgressUpdateSucceeded, false)
	if !strings.HasSuffix(output.String(), bar+"\n\nUpdated Peerimeter Agent from v0.19.0 to v0.19.1.\n") {
		t.Fatalf("update result was not written after the progress UI closed: %q", output.String())
	}
}

func TestSelfUpdateProgressCompletionColorsAreDistinct(t *testing.T) {
	plain := completedSelfUpdateProgressBar(selfUpdateProgressUpToDate, false)
	if strings.Contains(plain, "\x1b[") {
		t.Fatalf("color-disabled progress bar contains ANSI styling: %q", plain)
	}
	upToDate := completedSelfUpdateProgressBar(selfUpdateProgressUpToDate, true)
	updateAvailable := completedSelfUpdateProgressBar(selfUpdateProgressUpdateAvailable, true)
	if upToDate == updateAvailable {
		t.Fatal("up-to-date and update-available bars use the same color")
	}
	updateSucceeded := completedSelfUpdateProgressBar(selfUpdateProgressUpdateSucceeded, true)
	if updateSucceeded != upToDate {
		t.Fatal("successful update should use the completed green bar")
	}
}

func TestSelfUpdateProgressUsesSpinnerAndBarDuringUpdate(t *testing.T) {
	model := selfUpdateProgressModel{
		bar:     progress.New(progress.WithWidth(32)),
		spinner: spinner.New(spinner.WithSpinner(spinner.Line)),
	}
	updated, cmd := model.Update(selfUpdateProgressStart{message: "Checking the latest stable release"})
	model = updated.(selfUpdateProgressModel)
	view := model.View().Content
	if !model.spinnerOnly || !model.active || cmd == nil || !strings.Contains(view, "Checking the latest stable release") || model.spinner.View() == "" || model.spinner.View() == "(error)" || !strings.Contains(view, model.spinner.View()) || strings.Contains(view, "\n") {
		t.Fatalf("release check should show an active spinner: %+v %q", model, model.View().Content)
	}
	updated, cmd = model.Update(model.spinner.Tick())
	model = updated.(selfUpdateProgressModel)
	if cmd == nil || !model.active {
		t.Fatal("release check spinner did not continue")
	}

	updated, _ = model.Update(selfUpdateProgressStart{message: "Downloading release package"})
	model = updated.(selfUpdateProgressModel)
	view = model.View().Content
	if model.spinnerOnly || !model.active || !strings.Contains(view, "Downloading release package") || !strings.Contains(view, "\n") || !strings.Contains(view, model.spinner.View()) {
		t.Fatalf("update step should show a spinner above its progress bar: %q", view)
	}
	updated, cmd = model.Update(model.spinner.Tick())
	model = updated.(selfUpdateProgressModel)
	if cmd == nil || !model.active {
		t.Fatal("update step spinner did not continue")
	}
}

func TestSelfUpdateProgressHonorsDisabledColor(t *testing.T) {
	bar := newSelfUpdateProgressBar(false)
	if _, ok := bar.FullColor.(lipgloss.NoColor); !ok {
		t.Fatalf("disabled color mode uses %T for the filled progress bar", bar.FullColor)
	}
	if _, ok := bar.EmptyColor.(lipgloss.NoColor); !ok {
		t.Fatalf("disabled color mode uses %T for the empty progress bar", bar.EmptyColor)
	}
}

func TestSelfUpdateProgressDoesNotPrintOrangeUpdateAvailableBar(t *testing.T) {
	var output bytes.Buffer
	progress := newSelfUpdateProgress(&output)
	progress.tty = true
	finish, err := progress.start("Checking the latest stable release")
	if err != nil {
		t.Fatal(err)
	}
	finish(nil)
	progress.stop(selfUpdateProgressUpdateAvailable)
	if strings.Contains(output.String(), completedSelfUpdateProgressBar(selfUpdateProgressUpdateAvailable, false)) {
		t.Fatalf("release check printed the removed orange completion bar: %q", output.String())
	}
}

func TestSelfUpdateProgressAdvancesOnceAndWaitsForFinish(t *testing.T) {
	model := selfUpdateProgressModel{bar: progress.New(progress.WithWidth(32))}
	updatedTeaModel, _ := model.Update(selfUpdateProgressStart{message: "Downloading release package"})
	model = updatedTeaModel.(selfUpdateProgressModel)

	previous := model.percent
	for model.percent < 0.9 {
		updatedTeaModel, _ = model.Update(selfUpdateProgressTick{generation: model.generation})
		model = updatedTeaModel.(selfUpdateProgressModel)
		if model.percent < previous {
			t.Fatalf("progress moved backwards from %v to %v", previous, model.percent)
		}
		previous = model.percent
	}
	if model.percent != 0.9 {
		t.Fatalf("active progress = %v; want 0.9", model.percent)
	}
	updatedTeaModel, cmd := model.Update(selfUpdateProgressTick{generation: model.generation})
	if cmd != nil || updatedTeaModel.(selfUpdateProgressModel).percent != 0.9 {
		t.Fatal("progress did not stay at 90% while the update remained active")
	}
	updatedTeaModel, _ = model.Update(selfUpdateProgressFinish{})
	model = updatedTeaModel.(selfUpdateProgressModel)
	if got := model.percent; got != 0.9 || model.bar.Percent() != 0.9 {
		t.Fatalf("finished step progress = %v (bar target %v); want to retain 0.9", got, model.bar.Percent())
	}
	previous = model.bar.Percent()
	updatedTeaModel, _ = model.Update(selfUpdateProgressStart{message: "Starting the updated agent service"})
	model = updatedTeaModel.(selfUpdateProgressModel)
	if model.percent < previous || model.bar.Percent() < previous {
		t.Fatalf("progress moved backwards between update steps: previous %v, model %v, bar %v", previous, model.percent, model.bar.Percent())
	}
	updatedTeaModel, _ = model.Update(selfUpdateProgressTick{generation: model.generation})
	model = updatedTeaModel.(selfUpdateProgressModel)
	if model.percent < previous || model.bar.Percent() < previous {
		t.Fatalf("progress moved backwards near the end of an update step: previous %v, model %v, bar %v", previous, model.percent, model.bar.Percent())
	}
}
