// ---------------------------------------------------------------------------
// File: main.bicepparam
// Purpose: Default parameter values for the AI Code Scan Agent deployment.
//          Customise these values before running `az deployment sub create`.
// ---------------------------------------------------------------------------

using './main.bicep'

// Base name — used to derive all resource names (RG, AI Services, etc.)
// Must be alphanumeric with hyphens, 3-20 characters.
param baseName = 'ai-code-scan'

// Azure region — UK South as specified in requirements
param location = 'uksouth'

// GPT-5.1-Codex model configuration
param modelId = 'gpt-5.1-codex'
param modelDeploymentName = 'gpt-5.1-codex'
param modelSkuName = 'Standard'
param modelCapacity = 1

// Resource tags — adjust to match your organisation's tagging policy
param tags = {
  project: 'ai-code-scan-agent'
  environment: 'production'
  managedBy: 'bicep'
}
