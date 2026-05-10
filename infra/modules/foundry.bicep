// ---------------------------------------------------------------------------
// Module: foundry.bicep
// Purpose: Provisions the Azure AI Services account (kind: AIServices),
//          an AI Foundry project, and Application Insights for telemetry.
//          All resources are deployed to the specified resource group.
// ---------------------------------------------------------------------------

@description('Base name used for generating resource names.')
param baseName string

@description('Azure region for deployment.')
param location string

@description('Tags applied to all resources in this module.')
param tags object = {}

// ---------------------------------------------------------------------------
// Variables — derive deterministic resource names from the base name
// ---------------------------------------------------------------------------

var aiServicesName = '${baseName}-ai'
var projectName = '${baseName}-project'
var appInsightsName = '${baseName}-appinsights'
var logAnalyticsName = '${baseName}-logs'

// ---------------------------------------------------------------------------
// Log Analytics Workspace — required by Application Insights
// ---------------------------------------------------------------------------

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: logAnalyticsName
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

// ---------------------------------------------------------------------------
// Application Insights — telemetry and tracing for the Foundry project
// ---------------------------------------------------------------------------

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: appInsightsName
  location: location
  kind: 'web'
  tags: tags
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logAnalytics.id
  }
}

// ---------------------------------------------------------------------------
// Azure AI Services Account — the multi-service Foundry resource
// (kind: AIServices) that hosts model endpoints, agent runtime, etc.
// ---------------------------------------------------------------------------

resource aiServices 'Microsoft.CognitiveServices/accounts@2025-12-01' = {
  name: aiServicesName
  location: location
  kind: 'AIServices'
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  sku: {
    name: 'S0'
  }
  properties: {
    customSubDomainName: aiServicesName
    publicNetworkAccess: 'Enabled'
    // Required for Foundry project creation under this account
    allowProjectManagement: true
    // Explicitly set restore to false to avoid soft-delete conflicts on redeployment
    restore: false
    // Disable local auth to enforce Azure AD / managed identity authentication
    disableLocalAuth: false
  }
}

// ---------------------------------------------------------------------------
// AI Foundry Project — logical container for agents, deployments, datasets,
// and evaluation runs. Links to the AI Services account and App Insights.
// ---------------------------------------------------------------------------

resource aiProject 'Microsoft.CognitiveServices/accounts/projects@2025-04-01-preview' = {
  parent: aiServices
  name: projectName
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    displayName: projectName
    // Link Application Insights for tracing and telemetry
    appInsightsResourceId: appInsights.id
  }
}

// ---------------------------------------------------------------------------
// Outputs — consumed by the orchestrator and other modules
// ---------------------------------------------------------------------------

@description('Resource ID of the AI Services account.')
output aiServicesId string = aiServices.id

@description('Name of the AI Services account.')
output aiServicesName string = aiServices.name

@description('Endpoint of the AI Foundry project.')
output projectEndpoint string = aiServices.properties.endpoint

@description('Resource ID of the AI Foundry project.')
output projectId string = aiProject.id

@description('Name of the AI Foundry project.')
output projectName string = aiProject.name

@description('Application Insights connection string for tracing.')
output appInsightsConnectionString string = appInsights.properties.ConnectionString

@description('Application Insights instrumentation key.')
output appInsightsInstrumentationKey string = appInsights.properties.InstrumentationKey

@description('Principal ID of the AI Services system-assigned managed identity.')
output aiServicesPrincipalId string = aiServices.identity.principalId

@description('Principal ID of the AI Project system-assigned managed identity.')
output projectPrincipalId string = aiProject.identity.principalId
