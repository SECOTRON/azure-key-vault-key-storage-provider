# Pester tests for the pure helpers in scripts/windows/integration.ps1. The functions are
# extracted from the real script (not copied), so the tests always cover the shipped code.
BeforeAll {
    $path = Join-Path $PSScriptRoot '../../scripts/windows/integration.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $path), [ref]$null, [ref]$null)
    $wanted = 'Step', 'Assert', 'Invoke-Native', 'ConvertFrom-B64Url', 'Same-Bytes', 'Say', 'Send-Telemetry',
        'Read-Der', 'New-Der', 'Get-Slice', 'Split-Signed', 'ConvertFrom-DerEcdsa', 'Test-SignedBy', 'Get-HttpStatus', 'Get-EcCurve'
    $script:Crypto = 'System.Security.Cryptography'
    $defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $wanted -contains $n.Name }, $true)
    foreach ($d in $defs) { . ([scriptblock]::Create($d.Extent.Text)) }
    $script:results = New-Object System.Collections.Generic.List[object]
    $env:AKVKSP_PROGRESS_URL = $null
}

Describe 'ConvertFrom-B64Url' {
    It 'decodes base64url without padding, as Key Vault sends it' {
        Same-Bytes (ConvertFrom-B64Url 'AQAB') ([byte[]](1, 0, 1)) | Should -BeTrue
        Same-Bytes (ConvertFrom-B64Url 'AQA') ([byte[]](1, 0)) | Should -BeTrue
        Same-Bytes (ConvertFrom-B64Url '-_8') ([byte[]](0xFB, 0xFF)) | Should -BeTrue
    }
    It 'round-trips 256 bytes' {
        $big = [byte[]](0..255)
        $enc = [Convert]::ToBase64String($big).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        Same-Bytes (ConvertFrom-B64Url $enc) $big | Should -BeTrue
    }
    It 'returns a byte array' {
        (ConvertFrom-B64Url 'AQAB') -is [byte[]] | Should -BeTrue
    }
}

Describe 'Step' {
    It 'records passes and failures without throwing' {
        $script:results.Clear()
        Step 'passing' { $true } | Out-Null
        Step 'failing' { Assert $false 'boom' } | Out-Null
        $script:results.Count | Should -Be 2
        $script:results[0].Ok | Should -BeTrue
        $script:results[1].Ok | Should -BeFalse
    }
    It 'does not shadow a $name used by the caller''s scriptblock' {
        $script:results.Clear()
        $name = 'loop-value'
        $seen = $null
        Step 'title' { $script:seen = $name } | Out-Null
        $script:seen | Should -Be 'loop-value'
    }
}

# Uses sh; Windows PowerShell 5.1 has no $IsWindows, so test the OS variable.
Describe 'Invoke-Native' -Skip:($env:OS -eq 'Windows_NT') {
    It 'captures exit code, stdout and stderr' {
        $r = Invoke-Native 'sh' @('-c', 'echo out; echo err 1>&2; exit 3')
        $r.Code | Should -Be 3
        $r.Output | Should -Match 'out'
        $r.Output | Should -Match 'err'
    }
    It 'kills a command that exceeds its timeout' {
        $r = Invoke-Native 'sh' @('-c', 'sleep 30') 2
        $r.Code | Should -Be -1
        $r.Output | Should -Match 'timed out'
    }
    It 'passes arguments containing spaces as one argument' {
        (Invoke-Native 'sh' @('-c', 'echo "$0"', 'two words')).Output | Should -Be 'two words'
    }
}

Describe 'Test-SignedBy' {
    BeforeAll {
        function ConvertTo-B64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
        $sha256 = [System.Security.Cryptography.HashAlgorithmName]::SHA256
        $script:ec = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
        $q = $script:ec.ExportParameters($false).Q
        $script:ecJwk = [pscustomobject]@{ kty = 'EC'; crv = 'P-256'; x = (ConvertTo-B64Url $q.X); y = (ConvertTo-B64Url $q.Y) }
        $script:ecCert = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=ec', $script:ec, $sha256).CreateSelfSigned([DateTimeOffset]::UtcNow, [DateTimeOffset]::UtcNow.AddDays(1))
        $script:rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $p = $script:rsa.ExportParameters($false)
        $script:rsaJwk = [pscustomobject]@{ kty = 'RSA'; n = (ConvertTo-B64Url $p.Modulus); e = (ConvertTo-B64Url $p.Exponent) }
        $script:rsaCert = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=rsa', $script:rsa, $sha256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1).CreateSelfSigned([DateTimeOffset]::UtcNow, [DateTimeOffset]::UtcNow.AddDays(1))
    }
    It 'verifies an ECDSA P-256 certificate signature (DER r,s) against the signing key only' {
        Test-SignedBy $script:ecCert.RawData $script:ecJwk | Should -BeTrue
        $other = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256')).ExportParameters($false).Q
        Test-SignedBy $script:ecCert.RawData ([pscustomobject]@{ kty = 'EC'; crv = 'P-256'; x = (ConvertTo-B64Url $other.X); y = (ConvertTo-B64Url $other.Y) }) | Should -BeFalse
    }
    It 'verifies an ECDSA P-384 / SHA-384 certificate signature (48-byte r,s) against the signing key only' {
        $sha384 = [System.Security.Cryptography.HashAlgorithmName]::SHA384
        $k = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP384'))
        $q = $k.ExportParameters($false).Q
        $jwk = [pscustomobject]@{ kty = 'EC'; crv = 'P-384'; x = (ConvertTo-B64Url $q.X); y = (ConvertTo-B64Url $q.Y) }
        $cert = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=ec384', $k, $sha384).CreateSelfSigned([DateTimeOffset]::UtcNow, [DateTimeOffset]::UtcNow.AddDays(1))
        Test-SignedBy $cert.RawData $jwk | Should -BeTrue
        $other = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP384')).ExportParameters($false).Q
        Test-SignedBy $cert.RawData ([pscustomobject]@{ kty = 'EC'; crv = 'P-384'; x = (ConvertTo-B64Url $other.X); y = (ConvertTo-B64Url $other.Y) }) | Should -BeFalse
    }
    It 'verifies an RSA 3072 / SHA-384 certificate signature' {
        $k = [System.Security.Cryptography.RSA]::Create(3072)
        $p = $k.ExportParameters($false)
        $jwk = [pscustomobject]@{ kty = 'RSA'; n = (ConvertTo-B64Url $p.Modulus); e = (ConvertTo-B64Url $p.Exponent) }
        $cert = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=rsa3072', $k, [System.Security.Cryptography.HashAlgorithmName]::SHA384, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1).CreateSelfSigned([DateTimeOffset]::UtcNow, [DateTimeOffset]::UtcNow.AddDays(1))
        Test-SignedBy $cert.RawData $jwk | Should -BeTrue
        Test-SignedBy $cert.RawData $script:rsaJwk | Should -BeFalse
    }
    It 'verifies an RSA PKCS#1 v1.5 certificate signature and rejects a tampered one' {
        Test-SignedBy $script:rsaCert.RawData $script:rsaJwk | Should -BeTrue
        $bad = [byte[]]$script:rsaCert.RawData.Clone()
        $bad[40] = $bad[40] -bxor 1   # inside the signed part (serial number / issuer)
        Test-SignedBy $bad $script:rsaJwk | Should -BeFalse
    }
    It 'pads short ECDSA integers and strips the sign byte' {
        # SEQUENCE { INTEGER 0x00 0x80 ..(32 bytes), INTEGER 0x01 }
        $r = [byte[]](@(0x02, 0x21, 0x00, 0x80) + @(1..31))
        $s = [byte[]](0x02, 0x01, 0x01)
        $der = [byte[]](@(0x30, ($r.Length + $s.Length)) + $r + $s)
        $out = ConvertFrom-DerEcdsa $der
        $out.Length | Should -Be 64
        $out[0] | Should -Be 0x80
        $out[63] | Should -Be 1
        $out[32] | Should -Be 0
    }
    It 'reads long-form DER lengths' {
        $d = Read-Der ([byte[]](0x30, 0x82, 0x01, 0x00)) 0
        $d.Length | Should -Be 256
        $d.Content | Should -Be 4
    }
}

Describe 'Get-EcCurve' {
    It 'maps each Key Vault curve to its .NET name, size, hash and AD CS algorithm' {
        (Get-EcCurve ([pscustomobject]@{ crv = 'P-256' })).AdcsAlg | Should -Be 'ECDSA_P256'
        $c = Get-EcCurve ([pscustomobject]@{ crv = 'P-384' })
        $c.Name | Should -Be 'nistP384'; $c.Bits | Should -Be 384; $c.Hash | Should -Be 'SHA384'; $c.AdcsAlg | Should -Be 'ECDSA_P384'
        (Get-EcCurve ([pscustomobject]@{ crv = 'P-521' })).Hash | Should -Be 'SHA512'
        { Get-EcCurve ([pscustomobject]@{ crv = 'P-256K' }) } | Should -Throw
    }
}

Describe 'New-Der' {
    It 'encodes short and long lengths that Read-Der reads back' {
        foreach ($n in 0, 5, 127, 128, 255, 256, 1000) {
            $d = New-Der 0x04 (New-Object byte[] $n)
            $r = Read-Der $d 0
            $r.Tag | Should -Be 4
            $r.Length | Should -Be $n
            $r.End | Should -Be $d.Length
        }
    }
}

Describe 'Get-HttpStatus' {
    It 'returns the status code of a failed request, 0 without an HTTP response' {
        Get-HttpStatus ([pscustomobject]@{ Exception = [pscustomobject]@{ Response = [pscustomobject]@{ StatusCode = [System.Net.HttpStatusCode]::NotFound } } }) | Should -Be 404
        Get-HttpStatus ([pscustomobject]@{ Exception = [System.Exception]::new('404 Not Found') }) | Should -Be 0
    }
}
