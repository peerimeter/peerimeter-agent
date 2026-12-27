package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"rsc.io/qr"
)

const (
	cliQRCodeCallbackURI = "urn:peerimeter:qr-code"
	cliAuthModeBrowser   = "browser"
	cliAuthModeQRCode    = "qr_code"
	maxQRCodeInputBytes  = 128
)

func parseJoinAuthMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case "browser":
		return cliAuthModeBrowser, nil
	case "qr", "qr_code", "qr-code":
		return cliAuthModeQRCode, nil
	default:
		return "", errors.New("--auth-mode must be browser or qr_code")
	}
}

func promptJoinAuthMode(reader io.Reader, output io.Writer, color bool) (string, error) {
	if !isInteractiveTerminalIO(reader, output) {
		return cliAuthModeBrowser, nil
	}
	choices := []selectChoice{
		{
			id:          cliAuthModeBrowser,
			title:       "Browser authorization",
			description: "Open the dashboard in a browser on this machine (local callback)",
		},
		{
			id:          cliAuthModeQRCode,
			title:       "QR code authorization",
			description: "Scan a QR code or open the URL on another device and enter an 8-digit code",
		},
	}
	return promptSelectChoice(reader, output, "Choose enrollment authorization method", choices, color)
}

func renderQRCodeTerminal(content string) (string, error) {
	code, err := qr.Encode(content, qr.L)
	if err != nil {
		return "", fmt.Errorf("encode QR code: %w", err)
	}
	const quiet = 4
	size := code.Size + quiet*2
	dark := func(x, y int) bool {
		cx, cy := x-quiet, y-quiet
		if cx < 0 || cy < 0 || cx >= code.Size || cy >= code.Size {
			return false
		}
		return code.Black(cx, cy)
	}
	var builder strings.Builder
	for y := 0; y < size; y += 2 {
		for x := 0; x < size; x++ {
			top := dark(x, y)
			bottom := y+1 < size && dark(x, y+1)
			switch {
			case top && bottom:
				builder.WriteRune('█')
			case top:
				builder.WriteRune('▀')
			case bottom:
				builder.WriteRune('▄')
			default:
				builder.WriteByte(' ')
			}
		}
		builder.WriteByte('\n')
	}
	return builder.String(), nil
}

func normalizeQRCodeInput(raw string) (string, bool) {
	var digits strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsSpace(r) || r == '-' {
			continue
		}
		if r < '0' || r > '9' {
			return "", false
		}
		digits.WriteRune(r)
	}
	if digits.Len() != 8 {
		return "", false
	}
	return digits.String(), true
}

func readQRCodeInput(ctx context.Context, input io.Reader, output io.Writer) (string, error) {
	if _, err := fmt.Fprint(output, "Enter the 8-digit code from the dashboard: "); err != nil {
		return "", errors.New("could not display verification code prompt")
	}
	type codeResult struct {
		line string
		err  error
	}
	reader := bufio.NewReaderSize(input, maxQRCodeInputBytes)
	for {
		resultCh := make(chan codeResult, 1)
		go func() {
			line, err := readBoundedLine(reader, maxQRCodeInputBytes)
			resultCh <- codeResult{line: line, err: err}
		}()
		select {
		case <-ctx.Done():
			return "", errors.New("QR code authorization timed out or was canceled; rerun join to start a new approval")
		case result := <-resultCh:
			if result.err != nil && !errors.Is(result.err, io.EOF) {
				return "", errors.New("could not read verification code")
			}
			if len(result.line) == 0 && errors.Is(result.err, io.EOF) {
				return "", errors.New("verification code input closed before a code was entered")
			}
			if code, ok := normalizeQRCodeInput(result.line); ok {
				return code, nil
			}
			if errors.Is(result.err, io.EOF) {
				return "", errors.New("verification code must be exactly 8 digits")
			}
			if _, err := fmt.Fprint(output, "Invalid code. Enter exactly 8 digits (spaces or hyphens allowed): "); err != nil {
				return "", errors.New("could not display verification code error")
			}
		}
	}
}

func readBoundedLine(reader *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		buf = append(buf, fragment...)
		if len(buf) > limit {
			return "", errors.New("verification code input is too long")
		}
		if err == nil || !errors.Is(err, bufio.ErrBufferFull) {
			return string(buf), err
		}
	}
}

func createCLIQRAuthorization(ctx context.Context, apiURL, state, challenge, deviceName, deviceID string, allowHTTP bool) (cliAuthorizationStart, error) {
	body, _ := json.Marshal(map[string]string{
		"auth_mode":      cliAuthModeQRCode,
		"state":          state,
		"code_challenge": challenge,
		"device_name":    deviceName,
		"device_id":      deviceID,
	})
	data, err := postJSON(ctx, apiURL, "/api/v1/cli/authorization", body, allowHTTP)
	if err != nil {
		return cliAuthorizationStart{}, fmt.Errorf("could not start QR code authorization: %w", err)
	}
	var result cliAuthorizationStart
	if json.Unmarshal(data, &result) != nil {
		return cliAuthorizationStart{}, errors.New("service returned an invalid QR code authorization response")
	}
	return result, nil
}

func exchangeCLIQRCode(ctx context.Context, apiURL, requestID, code, verifier string, allowHTTP bool) (cliCredentialResponse, error) {
	body, _ := json.Marshal(map[string]string{
		"request_id":    requestID,
		"code":          code,
		"redirect_uri":  cliQRCodeCallbackURI,
		"code_verifier": verifier,
	})
	data, err := postJSON(ctx, apiURL, "/api/v1/cli/token", body, allowHTTP)
	if err != nil {
		return cliCredentialResponse{}, fmt.Errorf("could not exchange QR authorization code: %w", err)
	}
	var result cliCredentialResponse
	if json.Unmarshal(data, &result) != nil {
		return cliCredentialResponse{}, errors.New("service returned an invalid CLI credential response")
	}
	return result, nil
}

func runQRCodeJoin(ctx context.Context, app *application, options joinOptions) error {
	prepared, err := prepareCLIJoin(ctx, app, options)
	if err != nil {
		return err
	}
	state, err := randomURLToken(32)
	if err != nil {
		return errors.New("could not create QR authorization state")
	}
	verifier, err := randomURLToken(32)
	if err != nil {
		return errors.New("could not create QR authorization verifier")
	}
	challengeBytes := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	deviceName := defaultCLICredentialName(prepared.options.nodeID)
	start, err := createCLIQRAuthorization(ctx, prepared.apiURL, state, challenge, deviceName, prepared.deviceID, prepared.options.allowInsecureHTTP)
	if err != nil {
		return err
	}
	if start.RequestID == "" || !validAuthorizationURL(start.AuthorizationURL) {
		return errors.New("service returned an invalid QR authorization URL")
	}
	if err := printPreviousCLIScopeWarning(app.promptOut, prepared.previousNetworks); err != nil {
		return err
	}
	qrText, qrErr := renderQRCodeTerminal(start.AuthorizationURL)
	if qrErr == nil {
		if _, err := fmt.Fprintf(app.promptOut, "Scan this QR code with an authenticated device:\n\n%s\n", qrText); err != nil {
			return errors.New("could not display QR code")
		}
	}
	if _, err := fmt.Fprintf(app.promptOut, "Or open this URL in a browser:\n%s\n\n", start.AuthorizationURL); err != nil {
		return errors.New("could not display QR authorization URL")
	}
	waitCtx, cancel := context.WithTimeout(ctx, browserAuthorizationTimeout)
	defer cancel()
	code, err := readQRCodeInput(waitCtx, app.in, app.promptOut)
	if err != nil {
		return err
	}
	return completeCLIJoinWithExchange(ctx, app, prepared, func() (cliCredentialResponse, error) {
		return exchangeCLIQRCode(ctx, prepared.apiURL, start.RequestID, code, verifier, prepared.options.allowInsecureHTTP)
	})
}
