package recovery

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"time"

	cvcrypto "github.com/venuspcs/cybervault/internal/crypto"
	"github.com/venuspcs/cybervault/internal/vault"
	"github.com/venuspcs/cybervault/internal/version"
)

// SheetResult holds the generated printable Emergency Recovery Sheet artifacts.
type SheetResult struct {
	VaultID     string `json:"vault_id"`
	VaultName   string `json:"vault_name"`
	RecoveryKey string `json:"recovery_key"`
	QRSVG       string `json:"qr_svg"`
	HTML        string `json:"html"`
	HTMLPath    string `json:"html_path,omitempty"`
	QRPNGPath   string `json:"qr_png_path,omitempty"`
}

// GenerateSheet creates a printable 1-page HTML Emergency Recovery Sheet with an offline QR code.
func GenerateSheet(vaultDir, passphraseOrKey, outputDir string) (*SheetResult, error) {
	vaultDir = vault.ResolveVaultDir(vaultDir)
	meta, err := vault.LoadMeta(vaultDir)
	if err != nil {
		return nil, err
	}
	key, err := vault.UnlockVault(meta, passphraseOrKey)
	if err != nil {
		return nil, err
	}
	recKey := cvcrypto.FormatRecoveryKey(key)
	qrPayload := fmt.Sprintf("CYBERVAULT-RECOVERY|%s|%s", meta.VaultID, recKey)
	qrMat, err := EncodeQR(qrPayload)
	if err != nil {
		return nil, err
	}
	svg := qrMat.ToSVG(5)

	generatedAt := time.Now().UTC().Format("2006-01-02 15:04 UTC")
	pageHTML := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CyberVault Emergency Recovery Sheet — %s</title>
<style>
  @page { size: letter; margin: 0.6in; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #111827; max-width: 740px; margin: 0 auto; padding: 24px; line-height: 1.45; }
  .header { border-bottom: 3px solid #111827; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: baseline; }
  .brand { font-size: 22px; font-weight: 800; letter-spacing: 0.05em; }
  .badge { background: #dc2626; color: #fff; font-weight: 700; font-size: 11px; padding: 4px 10px; border-radius: 4px; letter-spacing: 0.08em; }
  .grid { display: grid; grid-template-columns: 1fr 220px; gap: 20px; align-items: start; margin-bottom: 18px; }
  .meta { background: #f3f4f6; border: 1px solid #d1d5db; border-radius: 8px; padding: 14px; font-size: 13px; }
  .meta div { margin-bottom: 6px; }
  .meta strong { display: inline-block; width: 120px; }
  .qr-box { border: 2px solid #111827; border-radius: 8px; padding: 10px; text-align: center; background: #fff; }
  .qr-box svg { width: 190px; height: 190px; display: block; margin: 0 auto; }
  .qr-caption { font-size: 11px; color: #4b5563; margin-top: 6px; }
  .key-box { background: #fef3c7; border: 2px dashed #b45309; border-radius: 8px; padding: 16px; margin-bottom: 18px; }
  .key-label { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: #92400e; margin-bottom: 6px; }
  .key-val { font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace; font-size: 16px; font-weight: 700; word-break: break-all; color: #111827; }
  .steps { border: 1px solid #d1d5db; border-radius: 8px; padding: 14px 18px; font-size: 13px; }
  .steps h3 { margin: 0 0 8px 0; font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; }
  .steps ol { margin: 0; padding-left: 20px; }
  .steps li { margin-bottom: 6px; }
  .footer { margin-top: 18px; font-size: 11px; color: #6b7280; border-top: 1px solid #e5e7eb; padding-top: 10px; display: flex; justify-content: space-between; }
  @media print { .no-print { display: none; } }
</style>
</head>
<body>
  <div class="header">
    <div class="brand">CYBERVAULT EMERGENCY RECOVERY SHEET</div>
    <div class="badge">STORE IN FIREPROOF SAFE</div>
  </div>
  <div class="grid">
    <div class="meta">
      <div><strong>Vault Name:</strong> %s</div>
      <div><strong>Vault ID:</strong> %s</div>
      <div><strong>Vault Mode:</strong> %s</div>
      <div><strong>Encryption:</strong> AES-256-GCM + %s</div>
      <div><strong>CyberVault:</strong> v%s</div>
      <div><strong>Generated:</strong> %s</div>
    </div>
    <div class="qr-box">
      %s
      <div class="qr-caption">Offline Recovery QR Code</div>
    </div>
  </div>
  <div class="key-box">
    <div class="key-label">Master Recovery Key (Unlocks Vault Even If Passphrase Is Forgotten)</div>
    <div class="key-val">%s</div>
  </div>
  <div class="steps">
    <h3>How To Recover Your Files On Any Fresh Computer</h3>
    <ol>
      <li>Connect your backup USB drive, mount your NAS/cloud folder, or insert <strong>Optical Disc 1</strong>.</li>
      <li>Locate the bundled portable restore binary (<code>CyberVault-Restore-windows-x64.exe</code> or <code>CyberVault-Restore-linux-x86_64</code>) in the backup root — no installation required.</li>
      <li>Run: <code>CyberVault-Restore --vault . --dest ./Restored --passphrase "%s"</code> (or use your original passphrase).</li>
      <li>Verify all files are restored cleanly. Keep this printed sheet locked away from the backup drive or inside a fireproof safe.</li>
    </ol>
  </div>
  <div class="footer">
    <span>CyberVault v%s &mdash; VeteranPrepper</span>
    <span>100%% Offline Generated &mdash; Never Transmitted</span>
  </div>
</body>
</html>
`,
		html.EscapeString(meta.Name),
		html.EscapeString(meta.Name),
		html.EscapeString(meta.VaultID),
		html.EscapeString(meta.Mode),
		html.EscapeString(meta.KDF.Algorithm),
		html.EscapeString(version.Version()),
		html.EscapeString(generatedAt),
		svg,
		html.EscapeString(recKey),
		html.EscapeString(recKey),
		html.EscapeString(version.Version()),
	)

	res := &SheetResult{
		VaultID:     meta.VaultID,
		VaultName:   meta.Name,
		RecoveryKey: recKey,
		QRSVG:       svg,
		HTML:        pageHTML,
	}

	if outputDir != "" {
		if err := os.MkdirAll(outputDir, 0o700); err == nil {
			htmlPath := filepath.Join(outputDir, fmt.Sprintf("CyberVault-Recovery-%s.html", meta.VaultID))
			if err := os.WriteFile(htmlPath, []byte(pageHTML), 0o600); err == nil {
				res.HTMLPath = htmlPath
			}
			if pngBytes, err := qrMat.ToPNG(6); err == nil {
				pngPath := filepath.Join(outputDir, fmt.Sprintf("CyberVault-Recovery-QR-%s.png", meta.VaultID))
				if err := os.WriteFile(pngPath, pngBytes, 0o600); err == nil {
					res.QRPNGPath = pngPath
				}
			}
		}
	}

	return res, nil
}
