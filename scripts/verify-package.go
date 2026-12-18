// Build this file inside the pinned urMail module to use the installer's parser.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/bushixiucai/urmail/internal/services/integration/catalog"
	"github.com/bushixiucai/urmail/internal/services/integration/plugin"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: verify-package PACKAGE.urplug")
	}
	stat, err := os.Stat(os.Args[1])
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 64<<20 {
		log.Fatal("expected a regular archive up to 64 MiB")
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	pkg, err := plugin.UnpackArchive(raw)
	if err != nil {
		log.Fatal(err)
	}
	if err := plugin.VerifyArchiveSignature(pkg, plugin.OfficialPublicKeyB64); err != nil {
		log.Fatal(err)
	}
	localized := catalog.ExtractLocalizedMeta(catalog.KindPlugin, pkg.Manifest.ID, pkg.I18nFiles)
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"digest":              fmt.Sprintf("sha256:%x", sha256.Sum256(raw)),
		"signature":           pkg.Signature,
		"permission_snapshot": pkg.Manifest.PermissionSnapshot(),
		"manifest":            json.RawMessage(pkg.ManifestRaw),
		"i18n":                localized,
	}); err != nil {
		log.Fatal(err)
	}
}
