// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package kv

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/vault-mcp-server/pkg/client"
	"github.com/hashicorp/vault-mcp-server/pkg/utils"
	"github.com/hashicorp/vault/api"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	log "github.com/sirupsen/logrus"
)

// ReadKvCertificateMetadata creates a tool that reads certificates from KV secrets and extracts metadata
func ReadKvCertificateMetadata(logger *log.Logger) server.ServerTool {
	return server.ServerTool{
		Tool: mcp.NewTool("read_kv_certificate_metadata",
			mcp.WithDescription("Read certificates stored as KV secrets under a parent path. Lists all sub-paths (domain names), reads certificate files (fullchain or fullchain.pem) from each, and extracts metadata from the certificates."),
			mcp.WithString("mount",
				mcp.Required(),
				mcp.Description("The mount path of the secret engine. For example, if certificates are stored under 'secrets/acme', this should be 'secrets' without the trailing slash."),
			),
			mcp.WithString("path",
				mcp.Required(),
				mcp.Description("The parent path under which certificate secrets are stored. For example, 'acme' if certificates are at 'acme/domain1/fullchain.pem'."),
			),
		),
		Handler: func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return readKvCertificateMetadataHandler(ctx, req, logger)
		},
	}
}

// CertificateMetadata represents extracted metadata from a certificate
type CertificateMetadata struct {
	Domain             string    `json:"domain"`
	SerialNumber       string    `json:"serial_number"`
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	CommonName         string    `json:"common_name"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	IsExpired          bool      `json:"is_expired"`
	IsValid            bool      `json:"is_valid"`
	DNSNames           []string  `json:"dns_names,omitempty"`
	IPAddresses        []string  `json:"ip_addresses,omitempty"`
	EmailAddresses     []string  `json:"email_addresses,omitempty"`
	URIs               []string  `json:"uris,omitempty"`
	KeyUsage           []string  `json:"key_usage,omitempty"`
	ExtKeyUsage        []string  `json:"extended_key_usage,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	Version            int       `json:"version"`
	Error              string    `json:"error,omitempty"`
}

func readKvCertificateMetadataHandler(ctx context.Context, req mcp.CallToolRequest, logger *log.Logger) (*mcp.CallToolResult, error) {
	logger.Debug("Handling read_kv_certificate_metadata request")

	args, ok := req.Params.Arguments.(map[string]interface{})
	if !ok {
		return mcp.NewToolResultError("Missing or invalid arguments format"), nil
	}

	mount, err := utils.ExtractMountPath(args)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	path, ok := args["path"].(string)
	if !ok || path == "" {
		return mcp.NewToolResultError("Missing or invalid 'path' parameter"), nil
	}

	logger.WithFields(log.Fields{
		"mount": mount,
		"path":  path,
	}).Debug("Reading KV certificate metadata")

	// Get Vault client from context
	vault, err := client.GetVaultClientFromContext(ctx, logger)
	if err != nil {
		logger.WithError(err).Error("Failed to get Vault client")
		return mcp.NewToolResultError(fmt.Sprintf("Failed to get Vault client: %v", err)), nil
	}

	mounts, err := vault.Sys().ListMounts()
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("failed to list mounts: %v", err)), nil
	}

	// Check if the mount exists
	if _, ok := mounts[mount+"/"]; !ok {
		return mcp.NewToolResultError(fmt.Sprintf("mount path '%s' does not exist. Use 'create_mount' with the type kv2 to create the mount.", mount)), nil
	}

	// Check if it's KV v2
	m := mounts[mount+"/"]
	isV2 := m.Options["version"] == "2"

	// List sub-paths (domains) under the given path
	domainPaths, err := listSubPaths(vault, mount, path, isV2, logger)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to list sub-paths: %v", err)), nil
	}

	if len(domainPaths) == 0 {
		logger.WithFields(log.Fields{
			"mount": mount,
			"path":  path,
		}).Debug("No sub-paths found")
		return mcp.NewToolResultText("[]"), nil
	}

	// Process each domain path
	results := []CertificateMetadata{}
	for _, domainPath := range domainPaths {
		// Remove trailing slash if present
		domainPath = strings.TrimSuffix(domainPath, "/")
		domainName := domainPath

		logger.WithFields(log.Fields{
			"mount":       mount,
			"domain":      domainName,
			"domain_path": domainPath,
		}).Debug("Processing domain")

		// Try to read certificate from "fullchain" or "fullchain.pem"
		certPEM, err := readCertificateFromKv(vault, mount, path, domainPath, isV2, logger)
		if err != nil {
			logger.WithError(err).WithField("domain", domainName).Warn("Failed to read certificate")
			results = append(results, CertificateMetadata{
				Domain: domainName,
				Error:  fmt.Sprintf("Failed to read certificate: %v", err),
			})
			continue
		}

		// Parse and extract metadata
		metadata, err := extractMetadataFromPEM(certPEM, domainName, logger)
		if err != nil {
			logger.WithError(err).WithField("domain", domainName).Warn("Failed to extract metadata")
			results = append(results, CertificateMetadata{
				Domain: domainName,
				Error:  fmt.Sprintf("Failed to extract metadata: %v", err),
			})
			continue
		}

		results = append(results, metadata)
	}

	jsonData, err := json.Marshal(results)
	if err != nil {
		logger.WithError(err).Error("Failed to marshal results to JSON")
		return mcp.NewToolResultError(fmt.Sprintf("Error marshaling JSON: %v", err)), nil
	}

	logger.WithFields(log.Fields{
		"mount":         mount,
		"path":          path,
		"domain_count":  len(domainPaths),
		"success_count": len(results),
	}).Debug("Successfully read KV certificate metadata")

	return mcp.NewToolResultText(string(jsonData)), nil
}

// listSubPaths lists all sub-paths (domains) under the given path
func listSubPaths(vault *api.Client, mount string, path string, isV2 bool, logger *log.Logger) ([]string, error) {
	// Construct the full path for listing
	fullPath := fmt.Sprintf("%s/%s", mount, strings.TrimPrefix(path, "/"))

	if isV2 {
		if path == "" {
			fullPath = fmt.Sprintf("%s/metadata/", mount)
		} else {
			fullPath = fmt.Sprintf("%s/metadata/%s", mount, strings.TrimPrefix(path, "/"))
		}
	}

	secret, err := vault.Logical().List(fullPath)
	if err != nil {
		return nil, fmt.Errorf("failed to list path '%s': %w", fullPath, err)
	}

	if secret == nil || secret.Data == nil {
		return []string{}, nil
	}

	keys, ok := secret.Data["keys"].([]interface{})
	if !ok {
		return []string{}, nil
	}

	domainPaths := []string{}
	for _, key := range keys {
		if keyStr, ok := key.(string); ok {
			domainPaths = append(domainPaths, keyStr)
		}
	}

	return domainPaths, nil
}

// readCertificateFromKv reads the certificate from KV secret, trying "fullchain" and "fullchain.pem"
func readCertificateFromKv(vault *api.Client, mount string, parentPath string, domainPath string, isV2 bool, logger *log.Logger) (string, error) {
	// Try both "fullchain" and "fullchain.pem"
	certNames := []string{"fullchain.pem", "fullchain"}

	for _, certName := range certNames {
		// Construct the full path
		secretPath := fmt.Sprintf("%s/%s/%s", parentPath, domainPath, certName)
		fullPath := fmt.Sprintf("%s/%s", mount, secretPath)

		if isV2 {
			fullPath = fmt.Sprintf("%s/data/%s", mount, secretPath)
		}

		logger.WithField("full_path", fullPath).Debug("Attempting to read certificate")

		secret, err := vault.Logical().Read(fullPath)
		if err != nil {
			logger.WithError(err).WithField("cert_name", certName).Debug("Failed to read certificate secret")
			continue
		}

		if secret == nil {
			continue
		}

		// Extract the certificate value
		var secretData map[string]interface{}
		if isV2 {
			if data, ok := secret.Data["data"].(map[string]interface{}); ok {
				secretData = data
			} else {
				continue
			}
		} else {
			secretData = secret.Data
		}

		// Try to get the certificate value
		// The key might be "fullchain", "fullchain.pem", or the value might be directly stored
		var certValue string
		if val, ok := secretData[certName].(string); ok {
			certValue = val
		} else if val, ok := secretData["fullchain"].(string); ok {
			certValue = val
		} else if val, ok := secretData["fullchain.pem"].(string); ok {
			certValue = val
		} else if len(secretData) == 1 {
			// If there's only one key, use its value
			for _, v := range secretData {
				if str, ok := v.(string); ok {
					certValue = str
					break
				}
			}
		}

		if certValue != "" {
			logger.WithField("cert_name", certName).Debug("Successfully found certificate")
			return certValue, nil
		}
	}

	return "", fmt.Errorf("certificate not found at path '%s/%s' (tried: fullchain.pem, fullchain)", parentPath, domainPath)
}

// extractMetadataFromPEM parses a PEM certificate and extracts metadata
func extractMetadataFromPEM(certPEM string, domainName string, logger *log.Logger) (CertificateMetadata, error) {
	// Parse the PEM certificate - handle multiple certificates in the chain
	// We'll extract metadata from the first (leaf) certificate
	var cert *x509.Certificate
	var block *pem.Block
	rest := []byte(certPEM)

	for {
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}

		if block.Type == "CERTIFICATE" {
			parsedCert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				logger.WithError(err).Warn("Failed to parse certificate block")
				continue
			}

			// Use the first certificate (leaf certificate)
			if cert == nil {
				cert = parsedCert
			}
		}
	}

	if cert == nil {
		return CertificateMetadata{}, fmt.Errorf("no valid certificate found in PEM data")
	}

	// Extract metadata
	now := time.Now()
	metadata := CertificateMetadata{
		Domain:             domainName,
		SerialNumber:       cert.SerialNumber.String(),
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		CommonName:         cert.Subject.CommonName,
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		IsExpired:          now.After(cert.NotAfter),
		IsValid:            now.After(cert.NotBefore) && now.Before(cert.NotAfter),
		DNSNames:           cert.DNSNames,
		IPAddresses:        make([]string, len(cert.IPAddresses)),
		EmailAddresses:     cert.EmailAddresses,
		URIs:               make([]string, len(cert.URIs)),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: cert.PublicKeyAlgorithm.String(),
		Version:            cert.Version,
	}

	// Convert IP addresses to strings
	for i, ip := range cert.IPAddresses {
		metadata.IPAddresses[i] = ip.String()
	}

	// Convert URIs to strings
	for i, uri := range cert.URIs {
		metadata.URIs[i] = uri.String()
	}

	// Extract key usage
	if cert.KeyUsage != 0 {
		keyUsages := []string{}
		if cert.KeyUsage&x509.KeyUsageDigitalSignature != 0 {
			keyUsages = append(keyUsages, "DigitalSignature")
		}
		if cert.KeyUsage&x509.KeyUsageContentCommitment != 0 {
			keyUsages = append(keyUsages, "ContentCommitment")
		}
		if cert.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
			keyUsages = append(keyUsages, "KeyEncipherment")
		}
		if cert.KeyUsage&x509.KeyUsageDataEncipherment != 0 {
			keyUsages = append(keyUsages, "DataEncipherment")
		}
		if cert.KeyUsage&x509.KeyUsageKeyAgreement != 0 {
			keyUsages = append(keyUsages, "KeyAgreement")
		}
		if cert.KeyUsage&x509.KeyUsageCertSign != 0 {
			keyUsages = append(keyUsages, "CertSign")
		}
		if cert.KeyUsage&x509.KeyUsageCRLSign != 0 {
			keyUsages = append(keyUsages, "CRLSign")
		}
		if cert.KeyUsage&x509.KeyUsageEncipherOnly != 0 {
			keyUsages = append(keyUsages, "EncipherOnly")
		}
		if cert.KeyUsage&x509.KeyUsageDecipherOnly != 0 {
			keyUsages = append(keyUsages, "DecipherOnly")
		}
		metadata.KeyUsage = keyUsages
	}

	// Extract extended key usage
	if len(cert.ExtKeyUsage) > 0 {
		extKeyUsages := []string{}
		for _, eku := range cert.ExtKeyUsage {
			switch eku {
			case x509.ExtKeyUsageAny:
				extKeyUsages = append(extKeyUsages, "Any")
			case x509.ExtKeyUsageServerAuth:
				extKeyUsages = append(extKeyUsages, "ServerAuth")
			case x509.ExtKeyUsageClientAuth:
				extKeyUsages = append(extKeyUsages, "ClientAuth")
			case x509.ExtKeyUsageCodeSigning:
				extKeyUsages = append(extKeyUsages, "CodeSigning")
			case x509.ExtKeyUsageEmailProtection:
				extKeyUsages = append(extKeyUsages, "EmailProtection")
			case x509.ExtKeyUsageIPSECEndSystem:
				extKeyUsages = append(extKeyUsages, "IPSECEndSystem")
			case x509.ExtKeyUsageIPSECTunnel:
				extKeyUsages = append(extKeyUsages, "IPSECTunnel")
			case x509.ExtKeyUsageIPSECUser:
				extKeyUsages = append(extKeyUsages, "IPSECUser")
			case x509.ExtKeyUsageTimeStamping:
				extKeyUsages = append(extKeyUsages, "TimeStamping")
			case x509.ExtKeyUsageOCSPSigning:
				extKeyUsages = append(extKeyUsages, "OCSPSigning")
			case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
				extKeyUsages = append(extKeyUsages, "MicrosoftServerGatedCrypto")
			case x509.ExtKeyUsageNetscapeServerGatedCrypto:
				extKeyUsages = append(extKeyUsages, "NetscapeServerGatedCrypto")
			case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
				extKeyUsages = append(extKeyUsages, "MicrosoftCommercialCodeSigning")
			case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
				extKeyUsages = append(extKeyUsages, "MicrosoftKernelCodeSigning")
			default:
				extKeyUsages = append(extKeyUsages, fmt.Sprintf("Unknown(%d)", int(eku)))
			}
		}
		metadata.ExtKeyUsage = extKeyUsages
	}

	return metadata, nil
}
