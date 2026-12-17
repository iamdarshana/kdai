param(
  [Parameter(Mandatory=$true)][string]$WebhookCert,
  [Parameter(Mandatory=$true)][string]$WebhookKey,
  [Parameter(Mandatory=$true)][string]$WebhookCA,
  [Parameter(Mandatory=$true)][string]$TrustDirectory,
  [Parameter(Mandatory=$true)][string]$ClusterCert,
  [Parameter(Mandatory=$true)][string]$ClusterKey,
  [Parameter(Mandatory=$true)][string]$ClusterPassphrase
)
$ErrorActionPreference = 'Stop'
foreach ($file in @($WebhookCert,$WebhookKey,$WebhookCA,$ClusterCert,$ClusterKey,$ClusterPassphrase)) {
  if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Required file not found: $file" }
}
foreach ($file in @('root.crt','issuing.crt','root.crl','issuing.crl')) {
  if (-not (Test-Path -LiteralPath (Join-Path $TrustDirectory $file) -PathType Leaf)) { throw "Trust directory missing $file" }
}
# Remove an existing fail-closed hook while rotating its trust/TLS inputs. The
# installation reapplies it only after the backing services and CA are ready.
kubectl delete validatingwebhookconfiguration kdai-validation --ignore-not-found
if ($LASTEXITCODE -ne 0) { throw 'Failed to suspend existing KDAI admission hook for installation' }
kubectl create namespace kdai-system --dry-run=client -o yaml | kubectl apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Failed to ensure kdai-system namespace' }
kubectl -n kdai-system create secret generic kdai-trust --from-file=$TrustDirectory --dry-run=client -o yaml | kubectl apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Failed to apply trust Secret' }
kubectl -n kdai-system create secret tls kdai-webhook-tls --cert=$WebhookCert --key=$WebhookKey --dry-run=client -o yaml | kubectl apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Failed to apply webhook TLS Secret' }
kubectl -n kdai-system create secret generic kdai-cluster-key --from-file=cluster.crt=$ClusterCert --from-file=cluster.key.kdai=$ClusterKey --from-file=passphrase=$ClusterPassphrase --dry-run=client -o yaml | kubectl apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Failed to apply cluster key Secret' }
kubectl apply -f (Join-Path $PSScriptRoot 'components.yaml')
if ($LASTEXITCODE -ne 0) { throw 'Failed to apply KDAI components' }
$ca = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $WebhookCA)))
$patchOps = [object[]]@(@{op='replace';path='/webhooks/0/clientConfig/caBundle';value=$ca})
$patch = ConvertTo-Json -InputObject $patchOps -Compress
kubectl patch validatingwebhookconfiguration kdai-validation --type=json -p $patch
if ($LASTEXITCODE -ne 0) { throw 'Failed to set webhook CA bundle' }
