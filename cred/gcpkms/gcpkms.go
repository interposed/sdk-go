// Package gcpkms is the GCP Cloud KMS binding for the credential plane: a
// cred.KMSClient that wraps a locally generated data key with a Cloud KMS key,
// binding each wrap to {owner, resource} through the KMS additional-authenticated-
// data field. Same shape as the awskms binding; the google-cloud dependency lives
// only here.
package gcpkms

import (
	"context"
	"crypto/rand"
	"fmt"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/api/option"

	"github.com/interposed/sdk-go/cred"
)

// Config configures the GCP KMS binding. Project, Location, KeyRing and Key are
// required; they name the crypto key. When SAJSON is empty Application Default
// Credentials are used (the box's service account); otherwise the given
// service-account JSON.
type Config struct {
	Project  string
	Location string
	KeyRing  string
	Key      string
	SAJSON   string // service-account JSON; blank => Application Default Credentials
}

// Client implements cred.KMSClient against GCP Cloud KMS.
type Client struct {
	kms     *kms.KeyManagementClient
	keyName string
}

// New builds the binding, using the service-account JSON when supplied, else ADC.
func New(ctx context.Context, c Config) (*Client, error) {
	var opts []option.ClientOption
	if c.SAJSON != "" {
		opts = append(opts, option.WithCredentialsJSON([]byte(c.SAJSON)))
	}
	cl, err := kms.NewKeyManagementClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("projects/%s/locations/%s/keyRings/%s/cryptoKeys/%s", c.Project, c.Location, c.KeyRing, c.Key)
	return &Client{kms: cl, keyName: name}, nil
}

// Close releases the KMS client.
func (c *Client) Close() error { return c.kms.Close() }

func aad(b cred.EncryptionContext) []byte {
	return []byte("iop.cred:" + b.Owner + "\x00" + b.Resource)
}

// GenerateDEK makes a fresh 32-byte data key locally and wraps it with the Cloud
// KMS key, binding the wrap to the context via AdditionalAuthenticatedData.
func (c *Client) GenerateDEK(ctx context.Context, bind cred.EncryptionContext) (plaintext, wrapped []byte, err error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, err
	}
	resp, err := c.kms.Encrypt(ctx, &kmspb.EncryptRequest{
		Name:                        c.keyName,
		Plaintext:                   dek,
		AdditionalAuthenticatedData: aad(bind),
	})
	if err != nil {
		return nil, nil, err
	}
	return dek, resp.Ciphertext, nil
}

// UnwrapDEK asks Cloud KMS to decrypt the wrapped data key under the same AAD;
// KMS refuses if the context does not match.
func (c *Client) UnwrapDEK(ctx context.Context, wrapped []byte, bind cred.EncryptionContext) ([]byte, error) {
	resp, err := c.kms.Decrypt(ctx, &kmspb.DecryptRequest{
		Name:                        c.keyName,
		Ciphertext:                  wrapped,
		AdditionalAuthenticatedData: aad(bind),
	})
	if err != nil {
		return nil, err
	}
	return resp.Plaintext, nil
}

var _ cred.KMSClient = (*Client)(nil)
