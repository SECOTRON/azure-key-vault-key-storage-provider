# Pester tests for the pure helpers in scripts/windows/enterprise-test.ps1 (Enterprise CA, OCSP
# and DNSSEC lab). The functions are extracted from the real script (not copied), so the tests
# always cover the shipped code. Runs under Windows PowerShell 5.1 (CI) and PowerShell 7.
BeforeAll {
    $path = Join-Path $PSScriptRoot '../../scripts/windows/enterprise-test.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $path), [ref]$null, [ref]$null)
    $wanted = 'Step', 'Assert', 'Assert-NoEarlierFailure', 'Assert-StepPassed', 'Format-FailureRecap', 'ConvertFrom-B64Url', 'Same-Bytes', 'Get-HttpStatus',
        'Get-CngErrorCode', 'New-Tlv', 'Read-Tlv', 'Get-TlvChildren', 'Get-TlvBytes', 'ConvertFrom-OcspResponse'
    $defs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $wanted -contains $n.Name }, $true))
    if ($defs.Count -ne $wanted.Count) { throw "expected $($wanted.Count) functions, found $($defs.Count): $(($defs | ForEach-Object Name) -join ', ')" }
    foreach ($d in $defs) { . ([scriptblock]::Create($d.Extent.Text)) }
    # The script's Say also appends to a blob through the VM's managed identity: not here.
    function Say([string]$Message) { $script:said.Add($Message) }
    $script:said = New-Object System.Collections.Generic.List[string]
    $script:results = New-Object System.Collections.Generic.List[object]

    # DER helpers for building test structures.
    function Oid([byte[]]$Body) { New-Tlv 0x06 $Body }
    function Seq { New-Tlv 0x30 ([byte[]]($args | ForEach-Object { $_ })) }
    # OCSPResponse { successful, [0] { id-pkix-ocsp-basic, OCTET STRING BasicOCSPResponse } }.
    function New-TestOcspResponse([byte[]]$CertStatus, [byte[]]$Certs) {
        $certId = Seq (Seq (Oid ([byte[]](0x2B, 0x0E, 0x03, 0x02, 0x1A)))) (New-Tlv 0x04 (New-Object byte[] 20)) (New-Tlv 0x04 (New-Object byte[] 20)) (New-Tlv 0x02 ([byte[]](0x01, 0x23)))
        $time = New-Tlv 0x18 ([Text.Encoding]::ASCII.GetBytes('20261223120000Z'))
        $single = Seq $certId $CertStatus $time
        $tbs = Seq (New-Tlv 0xA2 (New-Tlv 0x04 (New-Object byte[] 20))) $time (Seq $single)
        $alg = Seq (Oid ([byte[]](0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B))) ([byte[]](0x05, 0x00))
        $sig = New-Tlv 0x03 ([byte[]](@(0x00) + (1..256 | ForEach-Object { [byte]($_ % 256) })))
        $parts = @($tbs, $alg, $sig)
        if ($Certs) { $parts += , (New-Tlv 0xA0 (Seq $Certs)) }
        $basic = New-Tlv 0x30 ([byte[]]($parts | ForEach-Object { $_ }))
        $rb = Seq (Oid ([byte[]](0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01))) (New-Tlv 0x04 $basic)
        [pscustomobject]@{ Der = (Seq (New-Tlv 0x0A ([byte[]](0x00))) (New-Tlv 0xA0 $rb)); Tbs = $tbs; Signature = [byte[]](1..256 | ForEach-Object { [byte]($_ % 256) }) }
    }
}

Describe 'New-Tlv / Read-Tlv' {
    It 'round-trips short, one-byte and two-byte lengths' {
        foreach ($n in 0, 1, 127, 128, 255, 256, 4000) {
            $t = New-Tlv 0x04 (New-Object byte[] $n)
            $r = Read-Tlv $t 0
            $r.Tag | Should -Be 4
            $r.Offset | Should -Be 0
            ($r.End - $r.Start) | Should -Be $n
            $r.End | Should -Be $t.Length
        }
    }
    It 'uses the minimal DER length form' {
        (New-Tlv 0x30 (New-Object byte[] 127))[1] | Should -Be 127
        (New-Tlv 0x30 (New-Object byte[] 128))[1] | Should -Be 0x81
        (New-Tlv 0x30 (New-Object byte[] 256))[1] | Should -Be 0x82
    }
    It 'reads a TLV at an offset' {
        $b = [byte[]](@(0xFF, 0xFF) + (New-Tlv 0x02 ([byte[]](1, 2, 3))))
        $r = Read-Tlv $b 2
        $r.Tag | Should -Be 2
        $r.Start | Should -Be 4
        $r.End | Should -Be 7
    }
}

Describe 'Get-TlvChildren / Get-TlvBytes' {
    It 'lists the children of a SEQUENCE in order and returns their bytes' {
        $a = New-Tlv 0x02 ([byte[]](5)); $c = New-Tlv 0x04 (New-Object byte[] 200); $d = New-Tlv 0x05 ([byte[]]@())
        $seq = New-Tlv 0x30 ([byte[]]($a + $c + $d))
        $kids = Get-TlvChildren $seq (Read-Tlv $seq 0)
        $kids.Count | Should -Be 3
        ($kids | ForEach-Object Tag) -join ',' | Should -Be '2,4,5'
        Same-Bytes (Get-TlvBytes $seq $kids[1]) $c | Should -BeTrue
        (Get-TlvBytes $seq $kids[1] -Content).Length | Should -Be 200
        (Get-TlvBytes $seq $kids[2] -Content).Length | Should -Be 0
    }
    It 'returns a list even for a single child (no unrolling)' {
        $seq = New-Tlv 0x30 (New-Tlv 0x02 ([byte[]](1)))
        $kids = Get-TlvChildren $seq (Read-Tlv $seq 0)
        $kids.Count | Should -Be 1
        $kids[0].Tag | Should -Be 2
    }
}

Describe 'ConvertFrom-OcspResponse' {
    It 'reads a good response: status, signed part, signature algorithm and signature' {
        $t = New-TestOcspResponse ([byte[]](0x80, 0x00)) $null
        $r = ConvertFrom-OcspResponse $t.Der
        $r.Status | Should -Be 0
        $r.CertStatus | Should -Be 'good'
        $r.SignatureAlgorithm | Should -Be '2A-86-48-86-F7-0D-01-01-0B'
        Same-Bytes $r.Tbs $t.Tbs | Should -BeTrue
        Same-Bytes $r.Signature $t.Signature | Should -BeTrue
        @($r.Certs).Count | Should -Be 0
    }
    It 'reads revoked and unknown statuses' {
        $revoked = New-Tlv 0xA1 (New-Tlv 0x18 ([Text.Encoding]::ASCII.GetBytes('20261201000000Z')))
        (ConvertFrom-OcspResponse (New-TestOcspResponse $revoked $null).Der).CertStatus | Should -Be 'revoked'
        (ConvertFrom-OcspResponse (New-TestOcspResponse ([byte[]](0x82, 0x00)) $null).Der).CertStatus | Should -Be 'unknown'
    }
    It 'returns the embedded responder certificate' {
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $cert = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=ocsp test', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1).CreateSelfSigned([DateTimeOffset]::UtcNow, [DateTimeOffset]::UtcNow.AddDays(1))
        $r = ConvertFrom-OcspResponse (New-TestOcspResponse ([byte[]](0x80, 0x00)) $cert.RawData).Der
        @($r.Certs).Count | Should -Be 1
        $r.Certs[0].Subject | Should -Be 'CN=ocsp test'
    }
    It 'stops at a non-successful response status' {
        $r = ConvertFrom-OcspResponse (New-Tlv 0x30 (New-Tlv 0x0A ([byte[]](0x06))))   # unauthorized
        $r.Status | Should -Be 6
        $r.CertStatus | Should -BeNullOrEmpty
        $r.Tbs | Should -BeNullOrEmpty
    }
}

Describe 'Get-HttpStatus' {
    It 'returns the numeric status of a failed web request' {
        $rec = [pscustomobject]@{ Exception = [pscustomobject]@{ Response = [pscustomobject]@{ StatusCode = [System.Net.HttpStatusCode]::NotFound } } }
        Get-HttpStatus $rec | Should -Be 404
        $rec.Exception.Response.StatusCode = [System.Net.HttpStatusCode]::Forbidden
        Get-HttpStatus $rec | Should -Be 403
    }
    It 'returns 0 when there was no HTTP response (never guesses from the message)' {
        Get-HttpStatus ([pscustomobject]@{ Exception = [System.Exception]::new('404 Not Found') }) | Should -Be 0
        Get-HttpStatus ([pscustomobject]@{ Exception = [pscustomobject]@{ Response = $null } }) | Should -Be 0
    }
}

Describe 'Get-CngErrorCode' {
    It 'returns the NTE code of a CryptographicException, also when wrapped' {
        $inner = [System.Security.Cryptography.CryptographicException]::new([int]0x80090010)   # NTE_PERM
        Get-CngErrorCode ([pscustomobject]@{ Exception = $inner }) | Should -Be '80090010'
        $outer = [System.Management.Automation.MethodInvocationException]::new('Exception calling "Delete"', $inner)
        Get-CngErrorCode ([pscustomobject]@{ Exception = $outer }) | Should -Be '80090010'
    }
    It 'returns an empty string for other exceptions' {
        Get-CngErrorCode ([pscustomobject]@{ Exception = [System.InvalidOperationException]::new('x') }) | Should -Be ''
    }
}

Describe 'ConvertFrom-B64Url' {
    It 'decodes base64url without padding' {
        Same-Bytes (ConvertFrom-B64Url 'AQAB') ([byte[]](1, 0, 1)) | Should -BeTrue
        Same-Bytes (ConvertFrom-B64Url '-_8') ([byte[]](0xFB, 0xFF)) | Should -BeTrue
    }
}

Describe 'Step / Assert / Assert-NoEarlierFailure' {
    BeforeEach { $script:results.Clear(); $script:said.Clear() }
    It 'records a pass, a failure with its message, and keeps going' {
        Step 'passing' { 'detail' }
        Step 'failing' { Assert $false 'boom {braces}' }
        $script:results.Count | Should -Be 2
        $script:results[0].Ok | Should -BeTrue
        $script:results[1].Ok | Should -BeFalse
        @($script:said | Where-Object { $_ -like 'PASS passing (*' }).Count | Should -Be 1
        ($script:said | Where-Object { $_ -like 'FAIL failing*' }) | Should -Match 'boom \{braces\}'
        $script:said | Should -Contain '  detail'
    }
    It 'skips a step after a failed one' {
        Step 'failing' { throw 'first' }
        Step 'chained' { Assert-NoEarlierFailure; 'ran' }
        $script:results[1].Ok | Should -BeFalse
        $script:said | Should -Not -Contain '  ran'
    }
}

Describe 'Assert-StepPassed / Format-FailureRecap' {
    BeforeEach { $script:results.Clear(); $script:said.Clear() }
    It 'runs a step after an unrelated failure when its prerequisite passed' {
        Step 'Install the provider' { 'ok' }
        Step 'chain' { throw 'broken' }
        Step 'independent' { Assert-StepPassed 'Install the provider'; 'ran' }
        $script:results[2].Ok | Should -BeTrue
        Step 'needs missing' { Assert-StepPassed 'Nothing like this' }
        $script:results[3].Ok | Should -BeFalse
    }
    It 'recaps each failed step with its error on one truncated line' {
        Step 'good' { 'x' }
        Step 'bad one' { throw "line one`nline two" }
        Step 'long' { throw ('y' * 500) }
        $recap = @(Format-FailureRecap $script:results 120)
        $recap.Count | Should -Be 2
        $recap[0] | Should -Match '^FAILED: bad one :: line one line two'
        $recap[1].Length | Should -Be 120
        $recap[1] | Should -Match '\.\.\.$'
    }
}
