// Command keygen generates ephemeral Ed25519 and ML-DSA-65 key pairs and
// publishes them to SSM Parameter Store out-of-band. Private key bytes are
// never written to the repository. Do not redirect stdout to a tracked file.
package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"apigw-authorizer/internal/config"
	pqcrypto "apigw-authorizer/internal/crypto"
)

func main() { os.Exit(run()) }

func run() int {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))

	put := flag.Bool("put", false, "write parameters to SSM (requires AWS credentials)")
	overwrite := flag.Bool("overwrite", false, "overwrite existing SSM parameters")
	edPrivName := flag.String("ed25519-private", "/pqc/apigw/ed25519/private", "SSM name for Ed25519 private SecureString")
	edPubName := flag.String("ed25519-public", "/pqc/apigw/ed25519/public", "SSM name for Ed25519 public String")
	mlPrivName := flag.String("mldsa65-private", "/pqc/apigw/mldsa65/private", "SSM name for ML-DSA-65 private SecureString")
	mlPubName := flag.String("mldsa65-public", "/pqc/apigw/mldsa65/public", "SSM name for ML-DSA-65 public String")
	region := flag.String("region", "", "AWS region (defaults to AWS_REGION)")
	flag.Parse()

	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		slog.Error("keygen", "error", err.Error())
		return 1
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		slog.Error("keygen", "error", err.Error())
		return 1
	}

	edPriv := ed.PrivateKeyBytes()
	edPub := ed.PublicKeyBytes()
	mlPriv := ml.PrivateKeyBytes()
	mlPub := ml.PublicKeyBytes()
	defer func() {
		clear(edPriv)
		clear(edPub)
		clear(mlPriv)
		clear(mlPub)
	}()

	edPrivB64 := base64.StdEncoding.EncodeToString(edPriv)
	edPubB64 := base64.StdEncoding.EncodeToString(edPub)
	mlPrivB64 := base64.StdEncoding.EncodeToString(mlPriv)
	mlPubB64 := base64.StdEncoding.EncodeToString(mlPub)

	slog.Info("generated",
		"ed25519_priv_bytes", len(edPriv),
		"ed25519_pub_bytes", len(edPub),
		"mldsa65_priv_bytes", len(mlPriv),
		"mldsa65_pub_bytes", len(mlPub),
	)

	if !*put {
		fmt.Fprintln(os.Stderr, "Dry-run: not writing keys to disk or SSM. Re-run with -put after reviewing names.")
		fmt.Fprintln(os.Stderr, "Example (values omitted; -put writes SecureString/String in-process):")
		fmt.Fprintf(os.Stderr, "  aws ssm put-parameter --name %q --type SecureString --value <ed25519-private-b64>\n", *edPrivName)
		fmt.Fprintf(os.Stderr, "  aws ssm put-parameter --name %q --type String --value <ed25519-public-b64>\n", *edPubName)
		fmt.Fprintf(os.Stderr, "  aws ssm put-parameter --name %q --type SecureString --value <mldsa65-private-b64>\n", *mlPrivName)
		fmt.Fprintf(os.Stderr, "  aws ssm put-parameter --name %q --type String --value <mldsa65-public-b64>\n", *mlPubName)
		return 0
	}

	ctx := context.Background()
	ssm, err := config.NewSSMStore(ctx, *region)
	if err != nil {
		slog.Error("ssm", "error", err.Error())
		return 1
	}
	type item struct {
		name   string
		value  string
		secure bool
	}
	for _, it := range []item{
		{*edPrivName, edPrivB64, true},
		{*edPubName, edPubB64, false},
		{*mlPrivName, mlPrivB64, true},
		{*mlPubName, mlPubB64, false},
	} {
		if err := ssm.Put(ctx, it.name, it.value, it.secure, *overwrite); err != nil {
			slog.Error("ssm_put", "name", it.name, "error", err.Error())
			return 1
		}
		slog.Info("ssm_put_ok", "name", it.name, "secure", it.secure, "value_bytes", len(it.value))
	}
	return 0
}
