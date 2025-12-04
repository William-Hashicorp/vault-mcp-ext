// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package pki

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hashicorp/vault-mcp-server/pkg/client"
	"github.com/hashicorp/vault-mcp-server/pkg/utils"
	"github.com/hashicorp/vault/api"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	log "github.com/sirupsen/logrus"
)

// ListPkiCertificate creates a tool for listing issued certificates under a PKI mount.
func ListPkiCertificate(logger *log.Logger) server.ServerTool {
	return server.ServerTool{
		Tool: mcp.NewTool("list_pki_certificate",
			mcp.WithDescription("Get a list of certificate serial numbers currently stored in the PKI mount."),
			mcp.WithString("mount",
				mcp.DefaultString("pki"),
				mcp.Description("The mount path of the PKI engine. Defaults to 'pki'."),
			),
		),
		Handler: func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return listPkiCertificateHandler(ctx, req, logger)
		},
	}
}

func listPkiCertificateHandler(ctx context.Context, req mcp.CallToolRequest, logger *log.Logger) (*mcp.CallToolResult, error) {
	logger.Debug("Handling list_pki_certificate request")

	args, ok := req.Params.Arguments.(map[string]interface{})
	if !ok {
		return mcp.NewToolResultError("Missing or invalid arguments format"), nil
	}

	mount, err := utils.ExtractMountPath(args)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	logger.WithField("mount", mount).Debug("Listing PKI certificates")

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

	fullPath := fmt.Sprintf("%s/certs", mount)
	secret, err := vault.Logical().List(fullPath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("failed to read path '%s': %v", fullPath, err)), nil
	}

	if secret == nil || secret.Data == nil {
		logger.WithField("mount", mount).Debug("No certificates found for PKI mount")
		return mcp.NewToolResultText("[]"), nil
	}

	rawKeys, ok := secret.Data["keys"].([]interface{})
	if !ok {
		logger.WithField("mount", mount).Debug("PKI certificate list response missing 'keys'")
		return mcp.NewToolResultText("[]"), nil
	}

	// Get revoked certificates and create a set for efficient lookup
	revokedSet, err := getRevokedCertificatesSet(vault, mount, logger)
	if err != nil {
		logger.WithError(err).Warn("Failed to get revoked certificates list, including all certificates")
		// Continue with all certificates if revocation check fails
		revokedSet = make(map[string]bool)
	}

	// Filter out revoked certificates
	filteredKeys := []interface{}{}
	revokedCount := 0
	for _, key := range rawKeys {
		serial, ok := key.(string)
		if !ok {
			continue
		}

		// Check if this serial is in the revoked set
		if isSerialRevoked(serial, revokedSet) {
			revokedCount++
			logger.WithFields(log.Fields{
				"mount":  mount,
				"serial": serial,
			}).Debug("Excluding revoked certificate from list")
			continue
		}

		filteredKeys = append(filteredKeys, serial)
	}

	jsonData, err := json.Marshal(filteredKeys)
	if err != nil {
		logger.WithError(err).Error("Failed to marshal certificate list to JSON")
		return mcp.NewToolResultError(fmt.Sprintf("Error marshaling JSON: %v", err)), nil
	}

	logger.WithFields(log.Fields{
		"mount":             mount,
		"total_count":       len(rawKeys),
		"revoked_count":     revokedCount,
		"certificate_count": len(filteredKeys),
	}).Debug("Successfully listed PKI certificates (excluding revoked)")

	return mcp.NewToolResultText(string(jsonData)), nil
}

// getRevokedCertificatesSet retrieves the list of revoked certificates and returns a set of normalized serials
func getRevokedCertificatesSet(vault *api.Client, mount string, logger *log.Logger) (map[string]bool, error) {
	revokedSet := make(map[string]bool)

	// Query the revoked certificates list
	fullPath := fmt.Sprintf("%s/certs/revoked", mount)
	secret, err := vault.Logical().List(fullPath)
	if err != nil {
		// If the endpoint doesn't exist or returns an error, return empty set
		return revokedSet, fmt.Errorf("failed to query revoked certificates: %w", err)
	}

	if secret == nil || secret.Data == nil {
		// No revoked certificates
		return revokedSet, nil
	}

	// Extract the list of revoked certificate serials
	revokedKeys, ok := secret.Data["keys"].([]interface{})
	if !ok {
		// No revoked certificates
		return revokedSet, nil
	}

	// Add all normalized formats of each revoked serial to the set
	for _, revokedKey := range revokedKeys {
		revokedSerial, ok := revokedKey.(string)
		if !ok {
			continue
		}

		// Add all normalized formats to the set for efficient lookup
		normalizedFormats := []string{
			revokedSerial,
			strings.ReplaceAll(revokedSerial, ":", "-"),
			strings.ReplaceAll(revokedSerial, ":", ""),
			strings.ToLower(revokedSerial),
			strings.ToUpper(revokedSerial),
			strings.ToLower(strings.ReplaceAll(revokedSerial, ":", "-")),
			strings.ToUpper(strings.ReplaceAll(revokedSerial, ":", "-")),
			strings.ToLower(strings.ReplaceAll(revokedSerial, ":", "")),
			strings.ToUpper(strings.ReplaceAll(revokedSerial, ":", "")),
		}

		for _, format := range normalizedFormats {
			revokedSet[format] = true
		}
	}

	return revokedSet, nil
}

// isSerialRevoked checks if a serial number is in the revoked set by comparing all normalized formats
func isSerialRevoked(serial string, revokedSet map[string]bool) bool {
	// Check all normalized formats of the serial
	serialFormats := []string{
		serial,
		strings.ReplaceAll(serial, ":", "-"),
		strings.ReplaceAll(serial, ":", ""),
		strings.ToLower(serial),
		strings.ToUpper(serial),
		strings.ToLower(strings.ReplaceAll(serial, ":", "-")),
		strings.ToUpper(strings.ReplaceAll(serial, ":", "-")),
		strings.ToLower(strings.ReplaceAll(serial, ":", "")),
		strings.ToUpper(strings.ReplaceAll(serial, ":", "")),
	}

	for _, format := range serialFormats {
		if revokedSet[format] {
			return true
		}
	}

	return false
}
