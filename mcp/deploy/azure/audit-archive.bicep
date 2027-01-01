// Write-once copy of the MCP server's console output (which carries the audit records), deployed
// by main.bicep into its own resource group when auditArchiveDays is above 0.
//
// Azure Monitor writes the copy through a diagnostic setting on the Container Apps environment.
// The blob container carries a container-level time-based retention policy, created unlocked:
// an unlocked policy can still be shortened or deleted, a locked one only extended. deploy.sh
// locks it only when asked (--audit-worm-lock).

@description('Storage account name, 3 to 24 lower case letters and digits.')
param accountName string

@description('Region. Must be the region of the Container Apps environment.')
param location string

@description('Days each blob is kept write-once, counted from its last append.')
@minValue(1)
@maxValue(146000)
param retentionDays int

@description('Create or update the unlocked retention policy. false once the policy is locked, because a deployment cannot update a locked policy.')
param managePolicy bool = true

param tags object = {}

resource account 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: accountName
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  tags: tags
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    networkAcls: { defaultAction: 'Allow', bypass: 'AzureServices' }
  }
}

// Soft delete and versioning stay off, so an unlocked archive can be removed in one pass.
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: account
  name: 'default'
  properties: {
    deleteRetentionPolicy: { enabled: false }
    containerDeleteRetentionPolicy: { enabled: false }
    isVersioningEnabled: false
  }
}

// The container Azure Monitor writes ContainerAppConsoleLogs to. It is created here so the
// retention policy is in place before the first blob arrives.
resource archive 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobs
  name: 'insights-logs-containerappconsolelogs'
  properties: { publicAccess: 'None' }
}

resource retention 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2023-05-01' = if (managePolicy) {
  parent: archive
  name: 'default'
  properties: {
    immutabilityPeriodSinceCreationInDays: retentionDays
    // Appends to existing blobs stay allowed; blocks already written cannot be changed or deleted.
    allowProtectedAppendWritesAll: true
  }
}

output storageAccountId string = account.id
