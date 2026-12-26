// SentinelOne SecOps MCP on Azure Container Apps, with managed TLS on the app's
// *.azurecontainerapps.io name, credentials from Azure Key Vault and caller authentication by
// Microsoft Entra ID (default), Okta or an API key.
//
// Deploy from this folder (see README.md here):
//   az deployment group create -g <resource-group> -f main.bicep -p @main.parameters.json

@description('Name prefix for every resource.')
param name string = 's1-secops-mcp'

@description('Region. Defaults to the resource group region.')
param location string = resourceGroup().location

@description('Container image pinned by digest, for example <registry>.azurecr.io/s1-secops-mcp-http@sha256:<digest>')
param image string

@description('Azure Container Registry name when the image is private there (the app pulls with its managed identity). Empty for a public image.')
param acrName string = ''

@description('Existing Key Vault (same resource group) that holds the secrets below. It must use Azure RBAC authorization.')
param keyVaultName string

@description('Key Vault secret holding the console URL, for example https://<name>.sentinelone.net')
param consoleUrlSecretName string = 's1-console-url'

@description('Key Vault secret holding the console API token (use a service user with a read-only role).')
param consoleTokenSecretName string = 's1-console-api-token'

@description('Optional Key Vault secrets for the threat-intelligence tools. Empty to leave them off.')
param virusTotalSecretName string = ''
param shodanSecretName string = ''

@description('Default S1 scope for SDL requests: <accountId> or <accountId>:<siteId>. Empty for none.')
param s1Scope string = ''

@allowed(['entra', 'okta', 'bearer'])
@description('How callers authenticate. entra: Entra ID access tokens. okta: Okta access tokens. bearer: an API key held in Key Vault.')
param authMode string = 'entra'

@description('entra: directory (tenant) id.')
param entraTenantId string = tenant().tenantId

@description('entra, required: accepted audiences, comma separated (the app id URI and/or the client id of the server app registration).')
param entraAudience string = ''

@description('entra: required delegated scopes, comma separated, for example mcp.access')
param entraRequiredScopes string = 'mcp.access'

@description('entra, required unless entraRequiredRoles is set: client ids of the apps allowed to call, comma separated (for example the Copilot Studio client app).')
param entraAllowedClientIds string = ''

@description('entra: app roles a caller must hold, comma separated. Use it instead of, or with, entraAllowedClientIds.')
param entraRequiredRoles string = ''

@description('entra: app roles that may make changes when readOnly is false, comma separated. Empty: every accepted caller may.')
param entraWriteRoles string = ''

@description('okta, required: issuer of a custom authorization server, https://<okta domain>/oauth2/<id>.')
param oktaIssuer string = ''

@description('okta, required: accepted audiences, comma separated.')
param oktaAudience string = ''

@description('okta, required: scopes the token must carry, comma separated.')
param oktaRequiredScopes string = 'mcp.access'

@description('okta, required unless oktaReadGroups is set: client ids of the apps allowed to call, comma separated.')
param oktaAllowedClientIds string = ''

@description('okta: the token claim that lists the groups of the caller.')
param oktaGroupsClaim string = 'groups'

@description('okta: groups that may call, comma separated.')
param oktaReadGroups string = ''

@description('okta: groups that may also make changes, comma separated. Required when readOnly is false.')
param oktaWriteGroups string = ''

@description('bearer: Key Vault secret holding the API key(s), comma separated, each at least 32 characters.')
param bearerSecretName string = 's1-mcp-api-key'

@description('Optional: Key Vault secret name to version id, for example { "s1-mcp-api-key": "<32 hex>" }. A secret listed here is read at exactly that version, so a new version takes effect on the next restart. A secret not listed uses its latest version, which Container Apps picks up within 30 minutes.')
param secretVersions object = {}

@description('Keep the server read-only. Set false only with a console token whose role allows exactly the intended writes.')
param readOnly bool = true

@description('Optional: only these tools are offered, comma separated. Empty offers all allowed tools.')
param toolAllowlist string = ''

@description('Offer skill_script_run, which runs the skills\' bundled scripts offline in a sandbox.')
param skillScripts bool = true

@description('Container size: small is 0.5 vCPU and 1 GiB; medium is 1 vCPU and 2 GiB.')
@allowed(['small', 'medium'])
param containerSize string = 'small'

@minValue(1)
@maxValue(10)
param maxReplicas int = 3

@description('Send the audit records to the AI SIEM over HEC. Needs auditHecUrl and the auditHecTokenSecretName secret in the vault. false keeps them in the container logs only, and needs auditFailMode open.')
param auditSiem bool = true

@description('AI SIEM ingest URL, https://ingest.<region>.sentinelone.net, with no path. Not a secret.')
param auditHecUrl string = ''

@description('Key Vault secret holding the SDL Log Write Key for the audit records. Use a key minted only for the audit trail.')
param auditHecTokenSecretName string = 's1-audit-hec-token'

@allowed(['open', 'closed-write', 'closed-all'])
@description('What the server does when the AI SIEM cannot take audit records. open: keep serving and record the gap. closed-write: refuse write tools. closed-all: refuse every tool call. closed-write and closed-all need auditSiem true.')
param auditFailMode string = 'open'

@description('Days of write-once retention for a copy of the console output in a separate storage account. 0 for no copy.')
@minValue(0)
@maxValue(146000)
param auditArchiveDays int = 0

@description('Resource group, already created, for the write-once copy. Required when auditArchiveDays is above 0.')
param auditArchiveResourceGroup string = ''

@description('Storage account name for the write-once copy, 3 to 24 lower case letters and digits. Required when auditArchiveDays is above 0.')
param auditArchiveAccountName string = ''

@description('Create or update the unlocked retention policy of the copy. Set false once the policy is locked, because a deployment cannot update a locked policy.')
param auditArchiveManagePolicy bool = true

var sizes = {
  small: { cpu: json('0.5'), memory: '1Gi' }
  medium: { cpu: json('1.0'), memory: '2Gi' }
}

var kvUri = 'https://${keyVaultName}${environment().suffixes.keyvaultDns}/secrets/'

// Key Vault references, each pinned to a version when secretVersions names one.
var consoleUrlRef = '${kvUri}${consoleUrlSecretName}${contains(secretVersions, consoleUrlSecretName) ? '/${secretVersions[consoleUrlSecretName]}' : ''}'
var consoleTokenRef = '${kvUri}${consoleTokenSecretName}${contains(secretVersions, consoleTokenSecretName) ? '/${secretVersions[consoleTokenSecretName]}' : ''}'
var virusTotalRef = '${kvUri}${virusTotalSecretName}${contains(secretVersions, virusTotalSecretName) ? '/${secretVersions[virusTotalSecretName]}' : ''}'
var shodanRef = '${kvUri}${shodanSecretName}${contains(secretVersions, shodanSecretName) ? '/${secretVersions[shodanSecretName]}' : ''}'
var bearerRef = '${kvUri}${bearerSecretName}${contains(secretVersions, bearerSecretName) ? '/${secretVersions[bearerSecretName]}' : ''}'
var auditHecTokenRef = '${kvUri}${auditHecTokenSecretName}${contains(secretVersions, auditHecTokenSecretName) ? '/${secretVersions[auditHecTokenSecretName]}' : ''}'
var auditToken = auditSiem && !empty(auditHecTokenSecretName)
var auditArchive = auditArchiveDays > 0
var kvSecretsUserRole = '4633458b-17de-408a-b874-0445c86b69e6'
var acrPullRole = '7f951dda-4ed3-4680-a7ca-43fe172d538d'

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-id'
  location: location
}

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: keyVaultName
}

// The identity may read only the secrets this app uses, not the whole vault.
var secretNames = concat(
  [consoleUrlSecretName, consoleTokenSecretName],
  empty(virusTotalSecretName) ? [] : [virusTotalSecretName],
  empty(shodanSecretName) ? [] : [shodanSecretName],
  authMode == 'bearer' ? [bearerSecretName] : [],
  auditToken ? [auditHecTokenSecretName] : []
)

resource vaultSecrets 'Microsoft.KeyVault/vaults/secrets@2023-07-01' existing = [for n in secretNames: {
  parent: vault
  name: n
}]

resource secretRead 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (n, i) in secretNames: {
  name: guid(vault.id, n, identity.id, kvSecretsUserRole)
  scope: vaultSecrets[i]
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', kvSecretsUserRole)
  }
}]

resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = if (!empty(acrName)) {
  name: empty(acrName) ? 'unused' : acrName
}

resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(acrName)) {
  name: guid(resourceGroup().id, identity.id, acrPullRole)
  scope: acr
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', acrPullRole)
  }
}

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${name}-logs'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

// Console logs go straight to the workspace, unless the write-once copy is on: diagnostic
// settings exist only with the azure-monitor destination, so the environment then sends its logs
// through the two diagnostic settings below.
resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${name}-env'
  location: location
  properties: {
    appLogsConfiguration: auditArchive ? {
      destination: 'azure-monitor'
    } : {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

module auditStore 'audit-archive.bicep' = if (auditArchive) {
  name: '${name}-audit-archive'
  scope: resourceGroup(auditArchiveResourceGroup)
  params: {
    accountName: auditArchiveAccountName
    location: location
    retentionDays: max(auditArchiveDays, 1)
    managePolicy: auditArchiveManagePolicy
    tags: { 's1-secops-kit': 'azure', 's1-secops-name': name, 's1-secops-role': 'audit-archive' }
  }
}

// The query copy in the workspace, in the resource-specific tables ContainerAppConsoleLogs and
// ContainerAppSystemLogs.
resource diagWorkspace 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (auditArchive) {
  name: '${name}-logs'
  scope: env
  properties: {
    workspaceId: logs.id
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      { category: 'ContainerAppConsoleLogs', enabled: true }
      { category: 'ContainerAppSystemLogs', enabled: true }
    ]
  }
}

// The write-once copy of the console output, audit records included.
resource diagArchive 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (auditArchive) {
  name: '${name}-audit-archive'
  scope: env
  properties: {
    storageAccountId: auditStore!.outputs.storageAccountId
    logs: [
      { category: 'ContainerAppConsoleLogs', enabled: true }
    ]
  }
}

var baseSecrets = [
  { name: 's1-console-url', keyVaultUrl: consoleUrlRef, identity: identity.id }
  { name: 's1-console-api-token', keyVaultUrl: consoleTokenRef, identity: identity.id }
]
var optionalSecrets = concat(
  empty(virusTotalSecretName) ? [] : [{ name: 'virustotal-api-key', keyVaultUrl: virusTotalRef, identity: identity.id }],
  empty(shodanSecretName) ? [] : [{ name: 'shodan-api-key', keyVaultUrl: shodanRef, identity: identity.id }],
  authMode == 'bearer' ? [{ name: 'mcp-api-key', keyVaultUrl: bearerRef, identity: identity.id }] : [],
  auditToken ? [{ name: 'audit-hec-token', keyVaultUrl: auditHecTokenRef, identity: identity.id }] : []
)

// The app's public name is <app>.<environment default domain>. The server accepts requests only
// for this host and builds its OAuth metadata from it.
var publicUrl = 'https://${name}.${env.properties.defaultDomain}'

var baseEnv = [
  { name: 'S1_CONSOLE_URL', secretRef: 's1-console-url' }
  { name: 'S1_CONSOLE_API_TOKEN', secretRef: 's1-console-api-token' }
  { name: 'S1_READ_ONLY', value: readOnly ? 'true' : 'false' }
  // The server refuses to start with write open to every caller unless this says so. It is true
  // only for an API key, or for Entra ID with no write roles.
  { name: 'MCP_ALLOW_ALL_CALLERS_WRITE', value: !readOnly && (authMode == 'bearer' || (authMode == 'entra' && empty(entraWriteRoles))) ? 'true' : 'false' }
  { name: 'MCP_AUTH', value: authMode }
  { name: 'MCP_TRUST_PROXY', value: 'true' }
  { name: 'MCP_PUBLIC_URL', value: publicUrl }
  { name: 'MCP_SKILL_SCRIPTS', value: skillScripts ? 'true' : 'false' }
]
var optionalEnv = concat(
  empty(s1Scope) ? [] : [{ name: 'S1_SCOPE', value: s1Scope }],
  empty(virusTotalSecretName) ? [] : [{ name: 'VIRUSTOTAL_API_KEY', secretRef: 'virustotal-api-key' }],
  empty(shodanSecretName) ? [] : [{ name: 'SHODAN_API_KEY', secretRef: 'shodan-api-key' }],
  empty(toolAllowlist) ? [] : [{ name: 'MCP_TOOLS', value: toolAllowlist }],
  authMode == 'bearer' ? [{ name: 'MCP_BEARER_TOKENS', secretRef: 'mcp-api-key' }] : authMode == 'okta' ? [
    { name: 'MCP_OKTA_ISSUER', value: oktaIssuer }
    { name: 'MCP_OKTA_AUDIENCE', value: oktaAudience }
    { name: 'MCP_OKTA_REQUIRED_SCOPES', value: oktaRequiredScopes }
    { name: 'MCP_OKTA_ALLOWED_CLIENT_IDS', value: oktaAllowedClientIds }
    { name: 'MCP_OKTA_GROUPS_CLAIM', value: oktaGroupsClaim }
    { name: 'MCP_OKTA_READ_GROUPS', value: oktaReadGroups }
    { name: 'MCP_OKTA_WRITE_GROUPS', value: oktaWriteGroups }
  ] : [
    { name: 'MCP_ENTRA_TENANT_ID', value: entraTenantId }
    { name: 'MCP_ENTRA_AUDIENCE', value: entraAudience }
    { name: 'MCP_ENTRA_REQUIRED_SCOPES', value: entraRequiredScopes }
    { name: 'MCP_ENTRA_ALLOWED_CLIENT_IDS', value: entraAllowedClientIds }
    { name: 'MCP_ENTRA_REQUIRED_ROLES', value: entraRequiredRoles }
    { name: 'MCP_ENTRA_WRITE_ROLES', value: entraWriteRoles }
  ]
)
// Audit trail. Only the MCP_AUDIT_* names: S1_HEC_* would also let the hec_ingest tool write with
// this key, and so write rows that look like audit records.
var auditEnv = concat(
  [
    { name: 'MCP_AUDIT_SIEM', value: auditSiem ? 'on' : 'off' }
    { name: 'MCP_AUDIT_FAIL_MODE', value: auditFailMode }
    { name: 'MCP_AUDIT_CLOUD', value: 'Azure' }
  ],
  empty(auditHecUrl) ? [] : [{ name: 'MCP_AUDIT_HEC_URL', value: auditHecUrl }],
  auditToken ? [{ name: 'MCP_AUDIT_HEC_TOKEN', secretRef: 'audit-hec-token' }] : []
)

resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: name
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  dependsOn: [secretRead, acrPull]
  properties: {
    managedEnvironmentId: env.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        transport: 'http'
        allowInsecure: false
      }
      registries: empty(acrName) ? [] : [
        { server: '${acrName}.azurecr.io', identity: identity.id }
      ]
      secrets: concat(baseSecrets, optionalSecrets)
    }
    template: {
      containers: [
        {
          name: 'mcp'
          image: image
          // The image runs the stdio server by default; `serve` runs MCP over HTTP.
          args: [ 'serve' ]
          resources: sizes[containerSize]
          env: concat(baseEnv, optionalEnv, auditEnv)
          probes: [
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8080 }, periodSeconds: 30 }
            { type: 'Readiness', httpGet: { path: '/readyz', port: 8080 }, periodSeconds: 10 }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: maxReplicas
        rules: [
          { name: 'http', http: { metadata: { concurrentRequests: '20' } } }
        ]
      }
    }
  }
}

@description('The MCP endpoint to give Copilot Studio or VS Code.')
output mcpUrl string = '${publicUrl}/mcp'

@description('Managed identity that reads the Key Vault secrets.')
output identityPrincipalId string = identity.properties.principalId
