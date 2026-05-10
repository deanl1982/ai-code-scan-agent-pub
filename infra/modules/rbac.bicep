// ---------------------------------------------------------------------------
// Module: rbac.bicep
// Purpose: Assigns Azure AI User role to the deployer for portal access.
//          This is the only RBAC needed for the Foundry-native agent approach
//          since the agent runs inside Foundry (no managed identity required).
// ---------------------------------------------------------------------------

@description('Resource ID of the AI Services account.')
param aiServicesId string

@description('Principal ID of the deploying user.')
param deployerPrincipalId string

// ---------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------

var azureAIUserRoleId = '53ca6127-db72-4b80-b1b0-d745d6d5456d'

// ---------------------------------------------------------------------------
// RBAC: Azure AI User — portal access for the deployer
// ---------------------------------------------------------------------------

resource aiUserForDeployer 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(aiServicesId, deployerPrincipalId, azureAIUserRoleId)
  scope: resourceGroup()
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', azureAIUserRoleId)
    principalId: deployerPrincipalId
    principalType: 'User'
  }
}
