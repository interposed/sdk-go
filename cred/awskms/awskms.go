// Package awskms is the AWS KMS binding for the credential plane: a cred.KMSClient
// backed by AWS KMS GenerateDataKey + Decrypt, with a KMS encryption context that
// binds each data key to {owner, resource}. The aws-sdk-go-v2 dependency lives
// only here, so the core cred seam (and anything that does not use AWS) stays
// dependency-free. GCP and Azure bindings are the same shape in sibling packages.
package awskms

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/interposed/sdk-go/cred"
)

// Config configures the AWS KMS binding. Region and KeyID are required. When
// AccessKeyID is empty the default credential chain is used (the box's IAM role,
// environment, or shared profile); otherwise the given static keys are used.
type Config struct {
	Region          string
	KeyID           string // KMS key id or ARN
	AccessKeyID     string // blank => default credential chain (recommended)
	SecretAccessKey string
	SessionToken    string
}

// Client implements cred.KMSClient against AWS KMS.
type Client struct {
	kms   *kms.Client
	keyID string
}

// New builds the binding, loading AWS config for the region and, when static keys
// are supplied, those credentials; otherwise the default chain.
func New(ctx context.Context, c Config) (*Client, error) {
	opts := []func(*config.LoadOptions) error{config.WithRegion(c.Region)}
	if c.AccessKeyID != "" {
		opts = append(opts, config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken)))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return &Client{kms: kms.NewFromConfig(cfg), keyID: c.KeyID}, nil
}

// encContext maps the credential-plane binding to the KMS encryption context AWS
// enforces as additional authenticated data on both wrap and unwrap.
func encContext(b cred.EncryptionContext) map[string]string {
	return map[string]string{"owner": b.Owner, "resource": b.Resource}
}

// GenerateDEK asks KMS for a fresh AES-256 data key bound to the context: the
// plaintext for immediate single use, the ciphertext blob to store.
func (c *Client) GenerateDEK(ctx context.Context, bind cred.EncryptionContext) (plaintext, wrapped []byte, err error) {
	out, err := c.kms.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{
		KeyId:             aws.String(c.keyID),
		KeySpec:           types.DataKeySpecAes256,
		EncryptionContext: encContext(bind),
	})
	if err != nil {
		return nil, nil, err
	}
	return out.Plaintext, out.CiphertextBlob, nil
}

// UnwrapDEK asks KMS to decrypt one wrapped data key under the same context; KMS
// refuses if the context does not match, so a DEK sealed for one resource cannot
// be opened for another.
func (c *Client) UnwrapDEK(ctx context.Context, wrapped []byte, bind cred.EncryptionContext) ([]byte, error) {
	out, err := c.kms.Decrypt(ctx, &kms.DecryptInput{
		CiphertextBlob:    wrapped,
		EncryptionContext: encContext(bind),
		KeyId:             aws.String(c.keyID),
	})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}

var _ cred.KMSClient = (*Client)(nil)
