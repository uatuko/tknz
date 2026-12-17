package auth

import (
	"html/template"
	"log"
	"os"
	"testing"

	"go.tknz.dev/internal/db"
)

func TestMain(m *testing.M) {
	if err := db.Setup(); err != nil {
		log.Fatalf("failed to setup database: %v", err)
	}

	// Stub templates, the real ones are built from `tmpl/` and aren't available to tests
	errorTmpl = template.Must(template.New("error").Parse(`{{.ErrorDescription}}`))
	signUpVerifyEmailTmpl = template.Must(template.New("verify-email").Parse(
		`code={{.Code}} invalid={{.InvalidCode}} email={{.Email}} ttl={{.TtlMinutes}} action={{.VerifyAction}}`,
	))

	code := m.Run()
	db.Teardown()

	os.Exit(code)
}
