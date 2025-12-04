// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package pki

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

// ReadPkiCertificateMetadata creates a tool that reads a certificate and extracts metadata from it.
func ReadPkiCertificateMetadata(logger *log.Logger) server.ServerTool {
	return server.ServerTool{
		Tool: mcp.NewTool("read_pki_certificate_metadata",
			mcp.WithDescription("Read a certificate from Vault and extract metadata information from the certificate itself (common name, subject, issuer, validity dates, SANs, etc.)."),
			mcp.WithString("mount",
				mcp.DefaultString("pki"),
				mcp.Description("The mount path of the PKI engine. Defaults to 'pki'."),
			),
			mcp.WithString("serial",
				mcp.Required(),
				mcp.Description("The certificate serial number (as returned by list_pki_certificate)."),
			),
		),
		Handler: func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return readPkiCertificateMetadataHandler(ctx, req, logger)
		},
	}
}

// CertificateMetadata represents extracted metadata from a certificate
type CertificateMetadata struct {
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
}

func readPkiCertificateMetadataHandler(ctx context.Context, req mcp.CallToolRequest, logger *log.Logger) (*mcp.CallToolResult, error) {
	logger.Debug("Handling read_pki_certificate_metadata request")

	args, ok := req.Params.Arguments.(map[string]interface{})
	if !ok {
		return mcp.NewToolResultError("Missing or invalid arguments format"), nil
	}

	mount, err := utils.ExtractMountPath(args)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	serial, ok := args["serial"].(string)
	if !ok || strings.TrimSpace(serial) == "" {
		return mcp.NewToolResultError("Missing or invalid 'serial' parameter"), nil
	}
	serial = strings.TrimSpace(serial)

	logger.WithFields(log.Fields{
		"mount":  mount,
		"serial": serial,
	}).Debug("Reading PKI certificate to extract metadata")

	vault, err := client.GetVaultClientFromContext(ctx, logger)
	if err != nil {
		logger.WithError(err).Error("Failed to get Vault client")
		return mcp.NewToolResultError(fmt.Sprintf("Failed to get Vault client: %v", err)), nil
	}

	mounts, err := vault.Sys().ListMounts()
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("failed to list mounts: %v", err)), nil
	}

	if _, ok := mounts[mount+"/"]; !ok {
		return mcp.NewToolResultError(fmt.Sprintf("mount path '%s' does not exist, you should use 'enable_pki' if you want enable pki on this mount.", mount)), nil
	}

	// Normalize serial number: Vault accepts colon-separated, hyphen-separated, or no separators
	serialFormats := []string{
		serial,                               // Original format (colon-separated)
		strings.ReplaceAll(serial, ":", "-"), // Hyphen-separated
		strings.ReplaceAll(serial, ":", ""),  // No separators
		strings.ReplaceAll(strings.ReplaceAll(serial, ":", ""), "-", ""), // Remove both colons and hyphens
	}

	var secret *api.Secret
	var lastErr error
	var usedFormat string

	// Try to read the certificate with different serial formats
	for _, serialFormat := range serialFormats {
		fullPath := fmt.Sprintf("%s/cert/%s", mount, serialFormat)
		logger.WithField("full_path", fullPath).Debug("Attempting to read certificate")

		secret, err = vault.Logical().Read(fullPath)
		if err == nil && secret != nil && secret.Data != nil {
			usedFormat = serialFormat
			break
		}
		if err != nil {
			lastErr = err
			logger.WithError(err).WithField("serial_format", serialFormat).Debug("Failed to read with this serial format")
		}
	}

	if secret == nil || secret.Data == nil {
		logger.WithFields(log.Fields{
			"mount":      mount,
			"serial":     serial,
			"last_error": lastErr,
		}).Debug("No certificate found for serial with any format")

		errorMsg := fmt.Sprintf("No certificate found for serial '%s' on mount '%s'", serial, mount)
		if lastErr != nil {
			errorMsg += fmt.Sprintf(". Error: %v", lastErr)
		}
		return mcp.NewToolResultError(errorMsg), nil
	}

	// Check if certificate is revoked before processing
	isRevoked, err := checkCertificateRevocation(vault, mount, serial, logger)
	if err != nil {
		logger.WithError(err).Warn("Failed to check certificate revocation status, proceeding with caution")
		// Continue processing even if revocation check fails
	} else if isRevoked {
		logger.WithFields(log.Fields{
			"mount":  mount,
			"serial": serial,
		}).Info("Certificate is revoked, skipping metadata extraction")
		return mcp.NewToolResultError(fmt.Sprintf("Certificate with serial '%s' on mount '%s' has been revoked and cannot be processed", serial, mount)), nil
	}

	// Extract certificate from response
	certPEM, ok := secret.Data["certificate"].(string)
	if !ok {
		// Try ca_chain if certificate is not directly available
		if caChain, ok := secret.Data["ca_chain"].([]interface{}); ok && len(caChain) > 0 {
			if certStr, ok := caChain[0].(string); ok {
				certPEM = certStr
			}
		}
		if certPEM == "" {
			return mcp.NewToolResultError("Certificate data not found in Vault response"), nil
		}
	}

	// Parse the PEM certificate
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return mcp.NewToolResultError("Failed to decode PEM certificate"), nil
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		logger.WithError(err).Error("Failed to parse certificate")
		return mcp.NewToolResultError(fmt.Sprintf("Failed to parse certificate: %v", err)), nil
	}

	// Extract metadata
	metadata := extractCertificateMetadata(cert, serial)

	logger.WithFields(log.Fields{
		"mount":       mount,
		"serial":      serial,
		"used_format": usedFormat,
		"common_name": metadata.CommonName,
	}).Debug("Successfully extracted certificate metadata")

	jsonData, err := json.Marshal(metadata)
	if err != nil {
		logger.WithError(err).Error("Failed to marshal metadata to JSON")
		return mcp.NewToolResultError(fmt.Sprintf("Error marshaling JSON: %v", err)), nil
	}

	return mcp.NewToolResultText(string(jsonData)), nil
}

// checkCertificateRevocation checks if a certificate is revoked by querying Vault's revoked certificates list
func checkCertificateRevocation(vault *api.Client, mount string, serial string, logger *log.Logger) (bool, error) {
	// Query the revoked certificates list
	fullPath := fmt.Sprintf("%s/certs/revoked", mount)
	secret, err := vault.Logical().List(fullPath)
	if err != nil {
		// If the endpoint doesn't exist or returns an error, we can't determine revocation status
		return false, fmt.Errorf("failed to query revoked certificates: %w", err)
	}

	if secret == nil || secret.Data == nil {
		// No revoked certificates or empty response
		return false, nil
	}

	// Extract the list of revoked certificate serials
	revokedKeys, ok := secret.Data["keys"].([]interface{})
	if !ok {
		// No revoked certificates
		return false, nil
	}

	// Normalize serial formats for comparison
	serialFormats := []string{
		serial,                               // Original format (colon-separated)
		strings.ReplaceAll(serial, ":", "-"), // Hyphen-separated
		strings.ReplaceAll(serial, ":", ""),  // No separators
		strings.ToLower(serial),              // Lowercase
		strings.ToUpper(serial),              // Uppercase
	}

	// Check if any format of the serial is in the revoked list
	for _, revokedKey := range revokedKeys {
		revokedSerial, ok := revokedKey.(string)
		if !ok {
			continue
		}

		// Normalize revoked serial for comparison
		revokedSerialFormats := []string{
			revokedSerial,
			strings.ReplaceAll(revokedSerial, ":", "-"),
			strings.ReplaceAll(revokedSerial, ":", ""),
			strings.ToLower(revokedSerial),
			strings.ToUpper(revokedSerial),
		}

		// Compare all format combinations
		for _, serialFormat := range serialFormats {
			for _, revokedFormat := range revokedSerialFormats {
				if serialFormat == revokedFormat {
					logger.WithFields(log.Fields{
						"mount":          mount,
						"serial":         serial,
						"revoked_serial": revokedSerial,
					}).Debug("Certificate found in revoked list")
					return true, nil
				}
			}
		}
	}

	return false, nil
}

func extractCertificateMetadata(cert *x509.Certificate, originalSerial string) CertificateMetadata {
	now := time.Now()
	metadata := CertificateMetadata{
		SerialNumber:       originalSerial,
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

	return metadata
}
