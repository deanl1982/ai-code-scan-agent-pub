// ---------------------------------------------------------------------------
// File: main.bicep
// Purpose: Orchestrator template that provisions all Azure resources needed
//          for the AI Code Scan Agent (Foundry-native):
//            - Resource Group
//            - AI Services account + Foundry project + App Insights
//            - GPT-5.1-Codex model deployment
//            - RBAC for deployer portal access
//
// The agent itself runs natively inside Azure AI Foundry via the Agent
// Service — no container, ACR, or managed identity required.
//
// Usage:
//   az deployment sub create \
//     --location uksouth \
//     --template-file infra/main.bicep \
//     --parameters infra/main.bicepparam
// ---------------------------------------------------------------------------

targetScope = 'subscription'

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

@description('Base name for all resources. Must be alphanumeric with hyphens, 3-20 chars.')
@minLength(3)
@maxLength(20)
param baseName string

@description('Azure region for all resources. Defaults to UK South.')
param location string = 'uksouth'

@description('Model ID from the Azure AI model catalog.')
param modelId string = 'gpt-5.1-codex'

@description('Display name for the model deployment.')
param modelDeploymentName string = 'gpt-5.1-codex'

@description('SKU name for the model deployment.')
param modelSkuName string = 'Standard'

@description('Capacity units for the model deployment.')
param modelCapacity int = 1

@description('Principal ID of the deploying user for Azure AI User portal access. Empty string to skip.')
param deployerPrincipalId string = ''

@description('Tags applied to all resources.')
param tags object = {
  project: 'ai-code-scan-agent'
  environment: 'production'
  managedBy: 'bicep'
}

// ---------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------

var resourceGroupName = 'rg-${baseName}'

// ---------------------------------------------------------------------------
// Resource Group — container for all project resources
// ---------------------------------------------------------------------------

resource rg 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: resourceGroupName
  location: location
  tags: tags
}

// ---------------------------------------------------------------------------
// Module: Foundry — AI Services account, Foundry project, App Insights
// ---------------------------------------------------------------------------

module foundry 'modules/foundry.bicep' = {
  name: 'foundry-deployment'
  scope: rg
  params: {
    baseName: baseName
    location: location
    tags: tags
  }
}

// ---------------------------------------------------------------------------
// Module: RBAC — Azure AI User role for deployer portal access
// ---------------------------------------------------------------------------

module rbac 'modules/rbac.bicep' = if (!empty(deployerPrincipalId)) {
  name: 'rbac-deployment'
  scope: rg
  params: {
    aiServicesId: foundry.outputs.aiServicesId
    deployerPrincipalId: deployerPrincipalId
  }
}

// ---------------------------------------------------------------------------
// Module: Model Deployment — GPT-5.1-Codex endpoint
// Depends on: foundry (for AI Services account and project names)
// ---------------------------------------------------------------------------

module modelDeployment 'modules/model-deployment.bicep' = {
  name: 'model-deployment'
  scope: rg
  params: {
    aiServicesName: foundry.outputs.aiServicesName
    projectName: foundry.outputs.projectName
    deploymentName: modelDeploymentName
    modelId: modelId
    skuName: modelSkuName
    capacity: modelCapacity
  }
}

// ---------------------------------------------------------------------------
// Outputs — connection details for the agent application and pipelines
// ---------------------------------------------------------------------------

@description('Name of the resource group containing all resources.')
output resourceGroupName string = rg.name

@description('Endpoint URL of the AI Foundry project.')
output projectEndpoint string = foundry.outputs.projectEndpoint

@description('Name of the AI Foundry project.')
output projectName string = foundry.outputs.projectName

@description('Name of the model deployment.')
output modelDeploymentName string = modelDeployment.outputs.deploymentName

@description('Application Insights connection string.')
output appInsightsConnectionString string = foundry.outputs.appInsightsConnectionString
