param([string]$Source, [string]$Pki, [string]$Profile)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSDefaultParameterValues['Invoke-RestMethod:TimeoutSec'] = 20
$PSDefaultParameterValues['Invoke-WebRequest:TimeoutSec'] = 20
$PSDefaultParameterValues['Invoke-RestMethod:Headers'] = @{'x-mittelblau-driver'='aadinternals'}
$PSDefaultParameterValues['Invoke-WebRequest:Headers'] = @{'x-mittelblau-driver'='aadinternals'}
# Load the portable implementation scripts verbatim, avoiding the Windows-wide
# module loader. CI applies only the reviewed patches listed in README.md.
foreach ($file in @('CommonUtils.ps1','Configuration.ps1','AccessToken_utils.ps1','AccessToken.ps1','PRT_Utils.ps1','PRT.ps1','MFA_utils.ps1','MFA.ps1')) {
    . (Join-Path $Source $file)
}
# Reproduce the manifest's AADInt command prefix for its internal call.
Set-Alias -Name New-AADIntOTP -Value New-OTP
Read-Configuration
$tenant = '6973bb37-65f8-440e-b39e-dd57da64f6cf'
$client = '29d9ed98-a469-4536-ade2-f981bc1d605e'
$graph = 'https://graph.microsoft.com'
$redirect = 'https://login.microsoftonline.com/common/oauth2/nativeclient'
$base = "https://login.microsoftonline.com/$tenant"
$credentials = [pscredential]::new('tux@example.test', (ConvertTo-SecureString 'interop-test-password' -AsPlainText -Force))
$results = [System.Collections.Generic.List[object]]::new()
function Assert-True($Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Test-Case([string]$Name, [scriptblock]$Operation) {
    try {
        & $Operation | Out-Null
        $results.Add(@{test=$Name; passed=$true})
        Write-Host "PASS AADInternals: $Name"
    } catch {
        $results.Add(@{test=$Name; passed=$false; error_type=$_.Exception.GetType().Name})
        Write-Host "FAIL AADInternals: $Name ($($_.Exception.GetType().Name))"
        if ($env:MITTELBLAU_CLIENT_DEBUG -eq '1') {
            # Local debugging only; never upload error objects or token values.
            Write-Host $_.Exception.Message
            Write-Host $_.ScriptStackTrace
        }
    }
}
function Assert-Token([string]$Token, [bool]$Mfa=$false) {
    $parts = $Token.Split('.')
    Assert-True ($parts.Count -eq 3) 'Expected a signed JWT'
    $head = [Text.Encoding]::UTF8.GetString((Convert-B64ToByteArray $parts[0])) | ConvertFrom-Json
    $keys = Invoke-RestMethod -Uri "$base/discovery/v2.0/keys" -Headers @{"x-mittelblau-driver"="fixture"}
    $key = $keys.keys | Where-Object kid -EQ $head.kid
    $rsa = [Security.Cryptography.RSA]::Create()
    try {
        $rsa.ImportParameters([Security.Cryptography.RSAParameters]@{
            Modulus=(Convert-B64ToByteArray $key.n)
            Exponent=(Convert-B64ToByteArray $key.e)
        })
        $valid = $rsa.VerifyData([Text.Encoding]::ASCII.GetBytes("$($parts[0]).$($parts[1])"),
            (Convert-B64ToByteArray $parts[2]), [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        Assert-True $valid 'JWT signature did not verify'
    } finally { $rsa.Dispose() }
    $claims = Read-Accesstoken -AccessToken $Token
    Assert-True ($claims.tid -eq $tenant -and $claims.aud -eq $graph) 'Wrong token tenant or audience'
    Assert-True ($claims.exp -gt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) 'Expired token'
    if ($Mfa) { Assert-True ($claims.amr -contains 'mfa') 'MFA assurance lost' }
    else { Assert-True (-not ($claims.amr -contains 'mfa') -and -not ($claims.amr -contains 'ngcmfa')) 'Password assurance elevated' }
}
Test-Case 'discovery' {
    $discovery = Get-OpenIDConfiguration -Domain 'example.test'
    Assert-True ($discovery.jwks_uri -match 'login.microsoftonline.com') 'Wrong OIDC discovery'
}
Test-Case 'managed-user-realm' {
    Assert-True ((Get-UserRealm -UserName $credentials.UserName).NameSpaceType -eq 'Managed') 'Wrong realm'
}
Test-Case 'credential-type' {
    Assert-True ((Get-CredentialType -UserName $credentials.UserName).IfExistsResult -eq 0) 'Known user missing'
}
# This RFC 6238 vector detects PowerShell's integer-rounding bug in the original
# Generate-tOTP. The tracked patch floors the counter before conversion.
Test-Case 'rfc6238-vector' {
    Assert-True ((Generate-tOTP -SecretKey 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' -Seconds 59 -Digits 8) -eq '94287082') 'RFC 6238 counter/truncation mismatch'
}
Test-Case 'kdf-independent-vector' {
    $context = [Text.Encoding]::ASCII.GetBytes('ci-independent-context')
    $secret = [byte[]](0..31)
    $derived = Get-PRTDerivedKey -Context $context -SessionKey $secret
    $hex = ([BitConverter]::ToString($derived)).Replace('-','').ToLowerInvariant()
    Assert-True ($hex -eq 'ef225a81019a1e1525d1e5a56e1c3eb939f7d859d05eabc3908324e71f0c7a60') 'KDF vector mismatch'
}
if ($Profile -eq 'totp') {
    Test-Case 'password-totp-authorization-code' {
        $reply = Prompt-Credentials -Credentials $credentials -Resource $graph -ClientId $client -Tenant $tenant -RedirectUri $redirect -ForceMFA $true -OTPSecretKey 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
        Assert-Token $reply.access_token $true
    }
} else {
    Test-Case 'password-ropc' {
        $script:reply = Prompt-Credentials -Credentials $credentials -Resource $graph -ClientId $client -Tenant $tenant -RedirectUri $redirect
        Assert-Token $script:reply.access_token
    }
    Test-Case 'refresh-token' {
        $tokens = Get-AccessTokenWithRefreshToken -Resource $graph -ClientId $client -TenantId $tenant -RefreshToken $script:reply.refresh_token -IncludeRefreshToken $true
        Assert-True ($tokens.Count -eq 2) 'Refresh token response incomplete'
        Assert-Token $tokens[0]
    }
    Test-Case 'invalid-refresh-rejected' {
        $rejected = $false
        try { Get-AccessTokenWithRefreshToken -Resource $graph -ClientId $client -TenantId $tenant -RefreshToken 'invalid' | Out-Null }
        catch { $rejected = $true }
        Assert-True $rejected 'Invalid refresh accepted'
    }
    Test-Case 'prt-kdf-v2-cookie' {
        # Use the PRT issued through ROADtools enrollment in the SAME instance.
        # Only the cookie signing and token exchange here are AADInternals paths.
        $prt = Get-Content (Join-Path $Pki 'road-prt.json') | ConvertFrom-Json
        $sessionKey = [Convert]::ToBase64String((Convert-HexToByteArray $prt.session_key))
        $cookie = New-UserPRTToken -RefreshToken $prt.refresh_token -SessionKey $sessionKey -KdfV2 $true
        $token = Get-AccessTokenWithPRTToken -Cookie $cookie -Resource $graph -ClientId $client -Tenant $tenant -RedirectUri $redirect
        Assert-Token $token.access_token
    }
}
$results | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $Pki 'aadinternals-outcomes.json')
if ($results.Where({-not $_.passed}).Count -gt 0) { exit 1 }
