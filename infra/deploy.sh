#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# File: infra/deploy.sh
# Purpose: Validates prerequisites and deploys all Azure infrastructure for
#          the AI Code Scan Agent using Bicep templates. Run this script
#          from the repository root.
#
# Usage:
#   chmod +x infra/deploy.sh
#   ./infra/deploy.sh                          # Uses defaults from main.bicepparam
#   ./infra/deploy.sh --base-name my-scanner   # Override the base name
#   ./infra/deploy.sh --location uksouth       # Override the location
#   ./infra/deploy.sh --what-if                # Preview changes without deploying
#
# Prerequisites:
#   - Azure CLI (az) >= 2.50.0
#   - Bicep CLI (bundled with Azure CLI)
#   - Active Azure subscription with Owner or Contributor role
#   - Logged in: az login
# ---------------------------------------------------------------------------

set -euo pipefail

# ---------------------------------------------------------------------------
# Resolve repository root from script location
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

# ---------------------------------------------------------------------------
# Default configuration — override with command-line flags
# ---------------------------------------------------------------------------
BASE_NAME="ai-code-scan"
LOCATION="uksouth"
TEMPLATE_FILE="infra/main.bicep"
PARAMS_FILE="infra/main.bicepparam"
WHAT_IF=false
DEPLOYMENT_NAME="ai-code-scan-agent-$(date +%Y%m%d%H%M%S)"

# ---------------------------------------------------------------------------
# Parse command-line arguments
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case $1 in
        --base-name)
            BASE_NAME="$2"
            shift 2
            ;;
        --location)
            LOCATION="$2"
            shift 2
            ;;
        --what-if)
            WHAT_IF=true
            shift
            ;;
        --help|-h)
            echo "Usage: $0 [--base-name NAME] [--location REGION] [--what-if]"
            echo ""
            echo "Options:"
            echo "  --base-name NAME   Base name for Azure resources (default: ai-code-scan)"
            echo "  --location REGION  Azure region (default: uksouth)"
            echo "  --what-if          Preview changes without deploying"
            echo "  --help, -h         Show this help message"
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1"
            echo "Run '$0 --help' for usage information."
            exit 1
            ;;
    esac
done

# ---------------------------------------------------------------------------
# Colour output helpers
# ---------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No colour

log_info()    { echo -e "${BLUE}[INFO]${NC} $*"; }
log_success() { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error()   { echo -e "${RED}[ERROR]${NC} $*"; }

# ---------------------------------------------------------------------------
# Step 1: Validate prerequisites
# ---------------------------------------------------------------------------
log_info "Checking prerequisites..."

# Check Azure CLI is installed
if ! command -v az &> /dev/null; then
    log_error "Azure CLI (az) is not installed."
    echo "  Install from: https://aka.ms/installazurecli"
    exit 1
fi
log_success "Azure CLI found: $(az version --query '"azure-cli"' -o tsv 2>/dev/null || az version -o tsv 2>/dev/null | head -1)"

# Check Bicep is available
if ! az bicep version &> /dev/null; then
    log_warn "Bicep CLI not found. Installing..."
    az bicep install
fi
log_success "Bicep CLI found: $(az bicep version 2>&1 | head -1)"

# Check Azure login status
if ! az account show &> /dev/null 2>&1; then
    log_error "Not logged in to Azure. Run 'az login' first."
    exit 1
fi

SUBSCRIPTION_NAME=$(az account show --query 'name' -o tsv)
SUBSCRIPTION_ID=$(az account show --query 'id' -o tsv)
log_success "Logged in to subscription: ${SUBSCRIPTION_NAME} (${SUBSCRIPTION_ID})"

# Check the user has sufficient permissions (Owner or Contributor at subscription level)
USER_OBJECT_ID=$(az ad signed-in-user show --query id -o tsv 2>/dev/null || echo "")
if [[ -n "$USER_OBJECT_ID" ]]; then
    ROLES=$(az role assignment list \
        --assignee "$USER_OBJECT_ID" \
        --query "[?contains(roleDefinitionName, 'Owner') || contains(roleDefinitionName, 'Contributor')].roleDefinitionName" \
        -o tsv 2>/dev/null || echo "")
    if [[ -z "$ROLES" ]]; then
        log_warn "Could not confirm Owner/Contributor role. Deployment may fail if permissions are insufficient."
    else
        log_success "Confirmed role(s): $(echo "$ROLES" | tr '\n' ', ' | sed 's/,$//')"
    fi
else
    log_warn "Could not determine signed-in user. Skipping role check."
fi

# ---------------------------------------------------------------------------
# Step 2: Validate Bicep templates
# ---------------------------------------------------------------------------
log_info "Validating Bicep templates..."

if [[ ! -f "$TEMPLATE_FILE" ]]; then
    log_error "Template file not found: $TEMPLATE_FILE"
    echo "  Run this script from the repository root directory."
    exit 1
fi

az bicep build --file "$TEMPLATE_FILE" --stdout > /dev/null
log_success "Bicep templates compiled successfully."

# ---------------------------------------------------------------------------
# Step 3: Register required resource providers
# ---------------------------------------------------------------------------
log_info "Ensuring required resource providers are registered..."

PROVIDERS=(
    "Microsoft.CognitiveServices"
    "Microsoft.ContainerRegistry"
    "Microsoft.ManagedIdentity"
    "Microsoft.OperationalInsights"
    "Microsoft.Insights"
)

for provider in "${PROVIDERS[@]}"; do
    STATE=$(az provider show --namespace "$provider" --query "registrationState" -o tsv 2>/dev/null || echo "NotRegistered")
    if [[ "$STATE" != "Registered" ]]; then
        log_info "Registering provider: $provider"
        az provider register --namespace "$provider" --wait
    fi
    log_success "Provider registered: $provider"
done

# ---------------------------------------------------------------------------
# Step 4: Deploy (or preview with --what-if)
# ---------------------------------------------------------------------------
if [[ "$WHAT_IF" == true ]]; then
    log_info "Running what-if preview (no resources will be created)..."
    DEPLOYER_PRINCIPAL_ID=$(az ad signed-in-user show --query id -o tsv 2>/dev/null || echo "")
    az deployment sub what-if \
        --location "$LOCATION" \
        --name "$DEPLOYMENT_NAME" \
        --template-file "$TEMPLATE_FILE" \
        --parameters "$PARAMS_FILE" \
        --parameters baseName="$BASE_NAME" location="$LOCATION" deployerPrincipalId="$DEPLOYER_PRINCIPAL_ID"
    log_info "What-if preview complete. No resources were created."
    exit 0
fi

log_info "Deploying infrastructure to Azure..."
log_info "  Deployment name: $DEPLOYMENT_NAME"
log_info "  Location: $LOCATION"
log_info "  Base name: $BASE_NAME"
echo ""

# Detect the deployer's principal ID for Azure AI User role assignment
DEPLOYER_PRINCIPAL_ID=$(az ad signed-in-user show --query id -o tsv 2>/dev/null || echo "")
if [[ -n "$DEPLOYER_PRINCIPAL_ID" ]]; then
    log_info "Deployer principal ID: $DEPLOYER_PRINCIPAL_ID (will assign Azure AI User role)"
fi

DEPLOY_OUTPUT=$(az deployment sub create \
    --location "$LOCATION" \
    --name "$DEPLOYMENT_NAME" \
    --template-file "$TEMPLATE_FILE" \
    --parameters "$PARAMS_FILE" \
    --parameters baseName="$BASE_NAME" location="$LOCATION" deployerPrincipalId="$DEPLOYER_PRINCIPAL_ID" \
    --query 'properties.outputs' \
    -o json)

log_success "Deployment completed successfully!"

# ---------------------------------------------------------------------------
# Step 5: Display outputs
# ---------------------------------------------------------------------------
echo ""
log_info "===== Deployment Outputs ====="
echo ""

PROJECT_ENDPOINT=$(echo "$DEPLOY_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['projectEndpoint']['value'])" 2>/dev/null || echo "N/A")
PROJECT_NAME=$(echo "$DEPLOY_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['projectName']['value'])" 2>/dev/null || echo "N/A")
ACR_LOGIN_SERVER=$(echo "$DEPLOY_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['acrLoginServer']['value'])" 2>/dev/null || echo "N/A")
ACR_NAME=$(echo "$DEPLOY_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['acrName']['value'])" 2>/dev/null || echo "N/A")
IDENTITY_CLIENT_ID=$(echo "$DEPLOY_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['identityClientId']['value'])" 2>/dev/null || echo "N/A")
MODEL_DEPLOYMENT=$(echo "$DEPLOY_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['modelDeploymentName']['value'])" 2>/dev/null || echo "N/A")
RESOURCE_GROUP=$(echo "$DEPLOY_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['resourceGroupName']['value'])" 2>/dev/null || echo "N/A")
APP_INSIGHTS_CS=$(echo "$DEPLOY_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['appInsightsConnectionString']['value'])" 2>/dev/null || echo "N/A")

echo "  Resource Group:               $RESOURCE_GROUP"
echo "  Project Endpoint:             $PROJECT_ENDPOINT"
echo "  Project Name:                 $PROJECT_NAME"
echo "  ACR Login Server:             $ACR_LOGIN_SERVER"
echo "  ACR Name:                     $ACR_NAME"
echo "  Managed Identity Client ID:   $IDENTITY_CLIENT_ID"
echo "  Model Deployment:             $MODEL_DEPLOYMENT"
echo "  App Insights Connection:      $APP_INSIGHTS_CS"
echo ""

# ---------------------------------------------------------------------------
# Step 6: Generate .env file for the agent application
# ---------------------------------------------------------------------------
ENV_FILE=".env"
log_info "Generating $ENV_FILE for the agent application..."

cat > "$ENV_FILE" << EOF
# ---------------------------------------------------------------------------
# Auto-generated by infra/deploy.sh on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# Azure AI Code Scan Agent — environment configuration
# ---------------------------------------------------------------------------

# Azure AI Foundry project endpoint
AZURE_AI_PROJECT_ENDPOINT=${PROJECT_ENDPOINT}

# Model deployment name (GPT-5.1-Codex)
MODEL_DEPLOYMENT_NAME=${MODEL_DEPLOYMENT}

# Azure Container Registry
ACR_LOGIN_SERVER=${ACR_LOGIN_SERVER}
ACR_NAME=${ACR_NAME}

# Managed Identity
AZURE_CLIENT_ID=${IDENTITY_CLIENT_ID}

# Application Insights
APPLICATIONINSIGHTS_CONNECTION_STRING=${APP_INSIGHTS_CS}

# Azure DevOps configuration (fill in manually)
AZURE_DEVOPS_ORG_URL=https://dev.azure.com/YOUR_ORG
AZURE_DEVOPS_PAT=

# Agent behaviour
CREATE_FIX_PR=true
SEVERITY_GATE=High
MAX_FILE_SIZE_KB=500
SCAN_TIMEOUT_SECONDS=600
EOF

log_success "Environment file written to $ENV_FILE"
log_warn "Remember to fill in AZURE_DEVOPS_ORG_URL and AZURE_DEVOPS_PAT manually."

echo ""
log_info "===== Next Steps ====="
echo "  1. Review and update .env with your Azure DevOps organisation URL and PAT"
echo "  2. Build the agent container: docker build -t ${ACR_LOGIN_SERVER}/ai-code-scan-agent:\$(date +%Y%m%d%H%M%S) ."
echo "  3. Push to ACR: az acr login --name ${ACR_NAME} && docker push <image>"
echo "  4. Deploy the hosted agent using the Foundry agent CLI or pipelines/deploy-agent.yml"
echo ""
log_success "Infrastructure deployment complete."
