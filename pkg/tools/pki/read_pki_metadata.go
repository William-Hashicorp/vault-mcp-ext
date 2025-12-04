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

// ReadPkiMetadata creates a tool that reads metadata for a certificate serial.
func ReadPkiMetadata(logger *log.Logger) server.ServerTool {
	return server.ServerTool{
		Tool: mcp.NewTool("read_pki_metadata",
			mcp.WithDescription("Read certificate metadata for a specific serial number without fetching the full certificate."),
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
			return readPkiMetadataHandler(ctx, req, logger)
		},
	}
}

func readPkiMetadataHandler(ctx context.Context, req mcp.CallToolRequest, logger *log.Logger) (*mcp.CallToolResult, error) {
	logger.Debug("Handling read_pki_metadata request")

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
	}).Debug("Reading PKI certificate metadata")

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
	// Try colon-separated first (as returned by list), then try hyphen-separated, then no separators
	serialFormats := []string{
		serial,                               // Original format (colon-separated)
		strings.ReplaceAll(serial, ":", "-"), // Hyphen-separated
		strings.ReplaceAll(serial, ":", ""),  // No separators
		strings.ReplaceAll(strings.ReplaceAll(serial, ":", ""), "-", ""), // Remove both colons and hyphens
	}

	var secret *api.Secret
	var lastErr error
	var usedFormat string

	for _, serialFormat := range serialFormats {
		fullPath := fmt.Sprintf("%s/cert/%s/metadata", mount, serialFormat)
		logger.WithField("full_path", fullPath).Debug("Attempting to read certificate metadata")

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
		}).Debug("No metadata found for certificate serial with any format")

		errorMsg := fmt.Sprintf("No certificate metadata found for serial '%s' on mount '%s'", serial, mount)
		if lastErr != nil {
			errorMsg += fmt.Sprintf(". Error: %v", lastErr)
		}
		errorMsg += ". Note: Certificate metadata may only be available if metadata storage was enabled when the certificate was issued."
		return mcp.NewToolResultError(errorMsg), nil
	}

	logger.WithFields(log.Fields{
		"mount":       mount,
		"serial":      serial,
		"used_format": usedFormat,
	}).Debug("Successfully read PKI certificate metadata")

	jsonData, err := json.Marshal(secret.Data)
	if err != nil {
		logger.WithError(err).Error("Failed to marshal metadata to JSON")
		return mcp.NewToolResultError(fmt.Sprintf("Error marshaling JSON: %v", err)), nil
	}

	return mcp.NewToolResultText(string(jsonData)), nil
}
