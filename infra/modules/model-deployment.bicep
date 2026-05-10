// ---------------------------------------------------------------------------
// Module: model-deployment.bicep
// Purpose: Deploys GPT-5.1-Codex as a model endpoint through the Azure AI
//          Foundry project. GPT-5.1-Codex is an Azure OpenAI model available
//          in UK South.
// ---------------------------------------------------------------------------

@description('Name of the AI Services account (parent resource).')
param aiServicesName string

@description('Name of the AI Foundry project to deploy the model under.')
param projectName string

@description('Display name for the serverless model deployment.')
param deploymentName string = 'gpt-5.1-codex'

@description('The model ID from the Azure AI model catalog.')
param modelId string = 'gpt-5.1-codex'

@description('SKU name for the deployment.')
param skuName string = 'Standard'

@description('Capacity units for the deployment (requests per minute).')
param capacity int = 1

// ---------------------------------------------------------------------------
// Reference: Existing AI Services account and project
// ---------------------------------------------------------------------------

resource aiServices 'Microsoft.CognitiveServices/accounts@2024-10-01' existing = {
  name: aiServicesName
}

resource aiProject 'Microsoft.CognitiveServices/accounts/projects@2025-04-01-preview' existing = {
  parent: aiServices
  name: projectName
}

// ---------------------------------------------------------------------------
// Model Deployment — GPT-5.1-Codex
// ---------------------------------------------------------------------------

resource modelDeployment 'Microsoft.CognitiveServices/accounts/projects/deployments@2025-04-01-preview' = {
  parent: aiProject
  name: deploymentName
  sku: {
    name: skuName
    capacity: capacity
  }
  properties: {
    model: {
      name: modelId
      format: 'OpenAI'
    }
  }
}

// ---------------------------------------------------------------------------
// Outputs
// ---------------------------------------------------------------------------

@description('Name of the model deployment.')
output deploymentName string = modelDeployment.name

@description('Resource ID of the model deployment.')
output deploymentId string = modelDeployment.id
