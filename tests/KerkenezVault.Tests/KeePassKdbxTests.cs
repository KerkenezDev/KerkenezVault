using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using KerkenezVault.Core.Generators;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Providers.KeePass;
using KerkenezVault.Core.Security;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class KeePassKdbxTests : IDisposable
{
    private readonly string _tempDir;

    public KeePassKdbxTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "KerkenezVault_KeePassTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void ChaCha20_Matches_Rfc8439_Section242_TestVector_And_Salsa20_Streams_Continuously()
    {
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte)i;
        byte[] nonce = Convert.FromHexString("000000000000004a00000000");
        byte[] plaintext = Encoding.ASCII.GetBytes(
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
        byte[] expectedCipher = Convert.FromHexString(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b" +
            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8" +
            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736" +
            "5af90bbf74a35be6b40b8eedf2785e42874d");

        byte[] actual = new byte[plaintext.Length];
        using (var enc = new ChaCha20Cipher(key, nonce, initialCounter: 1))
        {
            enc.Process(plaintext, actual);
        }
        Assert.Equal(expectedCipher, actual);

        // Verify streaming continuity across arbitrary splits (e.g. 17 bytes + remainder)
        byte[] splitDec = new byte[actual.Length];
        using (var dec = new ChaCha20Cipher(key, nonce, initialCounter: 1))
        {
            dec.Process(actual.AsSpan(0, 17), splitDec.AsSpan(0, 17));
            dec.Process(actual.AsSpan(17), splitDec.AsSpan(17));
        }
        Assert.Equal(plaintext, splitDec);

        // Salsa20/20 split-stream round-trip
        byte[] sNonce = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] sEnc = new byte[plaintext.Length];
        byte[] sDec = new byte[plaintext.Length];
        using (var s1 = new Salsa20Cipher(key, sNonce))
        {
            s1.Process(plaintext.AsSpan(0, 31), sEnc.AsSpan(0, 31));
            s1.Process(plaintext.AsSpan(31), sEnc.AsSpan(31));
        }
        Assert.NotEqual(plaintext, sEnc);
        using (var s2 = new Salsa20Cipher(key, sNonce))
        {
            s2.Process(sEnc, sDec);
        }
        Assert.Equal(plaintext, sDec);
    }

    [Theory]
    [InlineData(KdbxKdfKind.Argon2id, KdbxCipherKind.Aes256Cbc)]
    [InlineData(KdbxKdfKind.Argon2d, KdbxCipherKind.ChaCha20)]
    public async Task Kdbx4_RoundTrip_Create_Read_Edit_History_Folders_Delete(KdbxKdfKind kdf, KdbxCipherKind cipher)
    {
        string dbPath = Path.Combine(_tempDir, $"vault_{kdf}_{cipher}.kdbx");
        byte[] pwd = "MasterPass#2026!"u8.ToArray();

        using var provider = new KeePassVaultProvider(() => dbPath);
        var opts = new KdbxCreationOptions(kdf, cipher, MemoryKiB: 64, Iterations: 1, Parallelism: 1);

        using var initialKey = provider.CreateNewDatabase(dbPath, pwd, keyFilePath: null, "Test Vault", opts);
        Assert.Equal(64, initialKey.ByteLength);
        Assert.True(File.Exists(dbPath));

        // Verify raw KDBX 4.x magic, version, and Argon2 "M" stored in bytes
        byte[] rawBytes = File.ReadAllBytes(dbPath);
        Assert.Equal(Kdbx4Codec.Signature1, BinaryPrimitives.ReadUInt32LittleEndian(rawBytes.AsSpan(0, 4)));
        Assert.Equal(Kdbx4Codec.Signature2, BinaryPrimitives.ReadUInt32LittleEndian(rawBytes.AsSpan(4, 4)));
        Assert.Equal(4, BinaryPrimitives.ReadUInt16LittleEndian(rawBytes.AsSpan(10, 2)));
        var (parsedHdr, _) = Kdbx4Codec.ParseOuterHeader(rawBytes);
        Assert.Equal(cipher, parsedHdr.CipherKind);
        Assert.True(parsedHdr.KdfParams.TryGetUInt64("M", out ulong memBytes));
        Assert.Equal(64UL * 1024UL, memBytes);

        // Unlock via password
        Assert.True(provider.TryDeriveAndUnwrapUserKey(pwd, out var keyBuf, out string err), err);
        Assert.NotNull(keyBuf);
        using (keyBuf!)
        {
            // Create folder, rename folder, create item, edit item (creates History), and soft-delete a second item
            var folderRes = await provider.CreateFolderAsync("Work Accounts", keyBuf.AsReadOnlySpan().ToArray());
            Assert.True(folderRes.Succeeded, folderRes.Message);
            Assert.NotNull(folderRes.EntityId);

            var renameRes = await provider.RenameFolderAsync(folderRes.EntityId!, "Engineering", keyBuf.AsReadOnlySpan().ToArray());
            Assert.True(renameRes.Succeeded, renameRes.Message);

            using var draft = new VaultItemDraft
            {
                Name = "GitHub Prod",
                FolderId = folderRes.EntityId,
                Username = "ismail@kerkenez.dev",
                PrimaryUri = "https://github.com",
                Favorite = true,
                Reprompt = true,
                PasswordChars = SecretBuffer.FromChars("InitPass-111"),
                TotpChars = SecretBuffer.FromChars("otpauth://totp/GitHub:ismail?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"),
                NotesChars = SecretBuffer.FromChars("Production deploy token")
            };
            var createRes = await provider.CreateItemAsync(draft, keyBuf.AsReadOnlySpan().ToArray());
            Assert.True(createRes.Succeeded, createRes.Message);

            using var editDraft = new VaultItemDraft
            {
                Id = createRes.EntityId,
                Name = "GitHub Prod",
                FolderId = folderRes.EntityId,
                Username = "ismail@kerkenez.dev",
                PrimaryUri = "https://github.com",
                Favorite = true,
                Reprompt = true,
                PasswordChars = SecretBuffer.FromChars("RotatedPass-222"),
                TotpChars = SecretBuffer.FromChars("otpauth://totp/GitHub:ismail?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"),
                NotesChars = SecretBuffer.FromChars("Rotated notes")
            };
            var updateRes = await provider.UpdateItemAsync(editDraft, keyBuf.AsReadOnlySpan().ToArray());
            Assert.True(updateRes.Succeeded, updateRes.Message);

            using var trashDraft = new VaultItemDraft
            {
                Name = "Old Disposable",
                Username = "old",
                PasswordChars = SecretBuffer.FromChars("Disposable123")
            };
            var trashCreate = await provider.CreateItemAsync(trashDraft, keyBuf.AsReadOnlySpan().ToArray());
            Assert.True(trashCreate.Succeeded);
            var delRes = await provider.SoftDeleteItemAsync(trashCreate.EntityId!);
            Assert.True(delRes.Succeeded);
        }

        // Re-open with a fresh provider instance (cold reload from disk)
        using var provider2 = new KeePassVaultProvider(() => dbPath);
        Assert.True(provider2.TryDeriveAndUnwrapUserKey(pwd, out var key2, out string err2), err2);
        Assert.NotNull(key2);
        using (key2!)
        {
            var snap = provider2.LoadMetadata(key2.AsReadOnlySpan());
            Assert.Contains(snap.Folders, f => f.Name == "Engineering");
            Assert.DoesNotContain(snap.Folders, f => f.Name == "Recycle Bin");
            Assert.Single(snap.Items); // Soft-deleted item excluded by default!

            var item = snap.Items[0];
            Assert.Equal("GitHub Prod", item.Name);
            Assert.Equal("ismail@kerkenez.dev", item.Username);
            Assert.True(item.Favorite);
            Assert.True(item.Reprompt);
            Assert.True(item.HasPassword);
            Assert.True(item.HasTotp);

            var pwdRead = provider2.DecryptSecretField(item.Id, SecretFieldKind.Password, key2.AsReadOnlySpan());
            Assert.True(pwdRead.Succeeded);
            Assert.NotNull(pwdRead.ValueChars);
            using (pwdRead.ValueChars!)
            {
                Assert.Equal("RotatedPass-222", new string(pwdRead.ValueChars.AsReadOnlyCharSpan()));
            }

            var notesRead = provider2.DecryptSecretField(item.Id, SecretFieldKind.Notes, key2.AsReadOnlySpan());
            Assert.True(notesRead.Succeeded);
            Assert.NotNull(notesRead.ValueChars);
            using (notesRead.ValueChars!)
            {
                Assert.Equal("Rotated notes", new string(notesRead.ValueChars.AsReadOnlyCharSpan()));
            }

            // TOTP verification
            var totpRead = provider2.DecryptSecretField(item.Id, SecretFieldKind.TotpCode, key2.AsReadOnlySpan(), DateTimeOffset.FromUnixTimeSeconds(59));
            Assert.True(totpRead.Succeeded);
            Assert.NotNull(totpRead.ValueChars);
            using (totpRead.ValueChars!)
            {
                Assert.Equal(6, totpRead.ValueChars.CharLength);
            }
        }

        // Verify Recycle Bin opt-in includes soft-deleted item
        using var providerRecycle = new KeePassVaultProvider(() => dbPath, includeRecycleBinProvider: () => true);
        Assert.True(providerRecycle.TryDeriveAndUnwrapUserKey(pwd, out var keyRec, out _));
        Assert.NotNull(keyRec);
        using (keyRec!)
        {
            var snapAll = providerRecycle.LoadMetadata(keyRec.AsReadOnlySpan());
            Assert.Equal(2, snapAll.Items.Count);
            Assert.Contains(snapAll.Items, i => i.Name == "Old Disposable");
        }
    }

    [Fact]
    public void Kdbx4_CompositeKey_Supports_XmlV2Keyx_Raw32Byte_And_64ByteHex_KeyFiles()
    {
        byte[] rawKey = new byte[32];
        RandomNumberGenerator.Fill(rawKey);
        byte[] sha = SHA256.HashData(rawKey);
        string hashPrefix = Convert.ToHexString(sha.AsSpan(0, 4));
        string keyHex = Convert.ToHexString(rawKey);

        string keyxPath = Path.Combine(_tempDir, "test.keyx");
        File.WriteAllText(keyxPath, $"""
            <?xml version="1.0" encoding="utf-8"?>
            <KeyFile>
              <Meta>
                <Version>2.0</Version>
              </Meta>
              <Key>
                <Data Hash="{hashPrefix}">
                  {keyHex[..16]} {keyHex[16..32]} {keyHex[32..48]} {keyHex[48..]}
                </Data>
              </Key>
            </KeyFile>
            """);

        string raw32Path = Path.Combine(_tempDir, "raw32.key");
        File.WriteAllBytes(raw32Path, rawKey);

        string hex64Path = Path.Combine(_tempDir, "hex64.key");
        File.WriteAllText(hex64Path, keyHex);

        string dbPath = Path.Combine(_tempDir, "composite.kdbx");
        byte[] pwd = "CompositePassword!"u8.ToArray();
        var opts = new KdbxCreationOptions(KdbxKdfKind.Argon2id, KdbxCipherKind.Aes256Cbc, 64, 1, 1);

        using (var creator = new KeePassVaultProvider(() => dbPath, () => keyxPath))
        using (var k = creator.CreateNewDatabase(dbPath, pwd, keyxPath, "Composite DB", opts))
        {
            Assert.Equal(64, k.ByteLength);
        }

        // Password alone must fail
        using (var noKeyFile = new KeePassVaultProvider(() => dbPath))
        {
            Assert.False(noKeyFile.TryDeriveAndUnwrapUserKey(pwd, out _, out _));
        }

        // All 3 representations of the same 32-byte key must unlock the same DB!
        foreach (string kf in new[] { keyxPath, raw32Path, hex64Path })
        {
            using var p = new KeePassVaultProvider(() => dbPath, () => kf);
            Assert.True(p.TryDeriveAndUnwrapUserKey(pwd, out var okKey, out string err), $"Failed for {kf}: {err}");
            okKey?.Dispose();
        }

        // Tampered .keyx Hash attribute must fail verification
        string badKeyxPath = Path.Combine(_tempDir, "bad.keyx");
        File.WriteAllText(badKeyxPath, File.ReadAllText(keyxPath).Replace(hashPrefix, "DEADBEEF"));
        Assert.Throws<CryptographicException>(() => KdbxKeyFileParser.LoadKeyFileComponent(badKeyxPath));
    }

    [Fact]
    public async Task Kdbx4_Tampered_Header_Hmac_Or_Payload_Block_Is_Rejected_Before_Parsing()
    {
        string dbPath = Path.Combine(_tempDir, "tamper.kdbx");
        byte[] pwd = "TamperTestPassword!"u8.ToArray();
        var opts = new KdbxCreationOptions(KdbxKdfKind.Argon2id, KdbxCipherKind.ChaCha20, 64, 1, 1);

        using (var p = new KeePassVaultProvider(() => dbPath))
        using (var k = p.CreateNewDatabase(dbPath, pwd, null, "Tamper DB", opts))
        {
            using var d = new VaultItemDraft { Name = "Secret", PasswordChars = SecretBuffer.FromChars("TopSecret") };
            Assert.True((await p.CreateItemAsync(d, k.AsReadOnlySpan().ToArray())).Succeeded);
        }

        byte[] original = File.ReadAllBytes(dbPath);
        var (header, payloadOffset) = Kdbx4Codec.ParseOuterHeader(original);
        using var comp = KdbxKeyFileParser.ComputeCompositeKey(pwd, null);
        using var tKey = Kdbx4Codec.DeriveTransformedKey(comp.AsReadOnlySpan(), header.KdfParams);

        // 1. Corrupt magic bytes
        byte[] badMagic = original.ToArray();
        badMagic[0] ^= 0xFF;
        Assert.Throws<CryptographicException>(() => Kdbx4Codec.ReadDatabase(badMagic, tKey.AsReadOnlySpan()));

        // 2. Corrupt Header SHA-256 (first 32 bytes right after outer header)
        byte[] badHeaderSha = original.ToArray();
        badHeaderSha[payloadOffset] ^= 0x01;
        var exSha = Assert.Throws<CryptographicException>(() => Kdbx4Codec.ReadDatabase(badHeaderSha, tKey.AsReadOnlySpan()));
        Assert.Contains("SHA-256", exSha.Message);

        // 3. Corrupt Header HMAC-SHA256 (bytes payloadOffset+32 .. payloadOffset+64)
        byte[] badHeaderHmac = original.ToArray();
        badHeaderHmac[payloadOffset + 32] ^= 0x01;
        var exHmac = Assert.Throws<CryptographicException>(() => Kdbx4Codec.ReadDatabase(badHeaderHmac, tKey.AsReadOnlySpan()));
        Assert.Contains("HMAC-SHA256", exHmac.Message);

        // 4. Corrupt payload block byte (after payloadOffset + 64 + 36)
        byte[] badBlock = original.ToArray();
        badBlock[^10] ^= 0x40;
        var exBlock = Assert.Throws<CryptographicException>(() => Kdbx4Codec.ReadDatabase(badBlock, tKey.AsReadOnlySpan()));
        Assert.Contains("payload HMAC-SHA256", exBlock.Message);
    }

    [Fact]
    public async Task Kdbx4_Preserves_Unknown_Xml_CustomData_Binaries_History_MemorySafety_And_KeePass2_TimeOtp()
    {
        string dbPath = Path.Combine(_tempDir, "interop.kdbx");
        byte[] pwd = "InteropPassword!"u8.ToArray();
        var opts = new KdbxCreationOptions(KdbxKdfKind.Argon2id, KdbxCipherKind.Aes256Cbc, 64, 1, 1);

        // RFC 6238 SHA-1 test secret "12345678901234567890" in Base32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        const string rfcSecretB32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        DateTimeOffset t59 = DateTimeOffset.FromUnixTimeSeconds(59);

        using var db = Kdbx4Codec.CreateEmptyDatabase("Interop", opts);
        db.Binaries.Add(new KdbxInnerBinary(0x01, [0xDE, 0xAD, 0xBE, 0xEF]));
        var rootGroup = db.XmlDoc.Root!.Element("Root")!.Element("Group")!;

        string entryUuid = Kdbx4Codec.EncodeUuid(Guid.NewGuid());
        var entryEl = new XElement("Entry",
            new XElement("UUID", entryUuid),
            new XElement("IconID", "0"),
            new XElement("CustomPluginTag", new XAttribute("Vendor", "KeePassXC"), "PreserveMe"),
            Kdbx4Codec.CreateTimesElement(Kdbx4Codec.EncodeKdbx4Time(DateTimeOffset.UtcNow)),
            new XElement("String", new XElement("Key", "Title"), new XElement("Value", "Legacy TimeOtp Entry")),
            new XElement("String", new XElement("Key", "UserName"), new XElement("Value", "alice")),
            new XElement("String", new XElement("Key", "TimeOtp-Length"), new XElement("Value", "8")),
            new XElement("String", new XElement("Key", "TimeOtp-Period"), new XElement("Value", "30")),
            new XElement("String", new XElement("Key", "TimeOtp-Algorithm"), new XElement("Value", "HMAC-SHA-1")));

        var pwdVal = new XElement("Value", new XAttribute("Protected", "True"));
        db.SetProtectedValue(pwdVal, "OldPass1"u8);
        entryEl.Add(new XElement("String", new XElement("Key", "Password"), pwdVal));

        var otpVal = new XElement("Value", new XAttribute("Protected", "True"));
        db.SetProtectedValue(otpVal, Encoding.UTF8.GetBytes(rfcSecretB32));
        entryEl.Add(new XElement("String", new XElement("Key", "TimeOtp-Secret-Base32"), otpVal));

        entryEl.Add(new XElement("AutoType", new XElement("Enabled", "True"), new XElement("DefaultSequence", "{USERNAME}{TAB}{PASSWORD}{ENTER}")));
        entryEl.Add(new XElement("CustomData", new XElement("Item", new XElement("Key", "KP2A_URL"), new XElement("Value", "androidapp://test"))));
        rootGroup.Add(entryEl);

        using var comp = KdbxKeyFileParser.ComputeCompositeKey(pwd, null);
        using var tKey = Kdbx4Codec.DeriveTransformedKey(comp.AsReadOnlySpan(), db.OuterHeader.KdfParams);
        File.WriteAllBytes(dbPath, Kdbx4Codec.SerializeDatabase(db, tKey.AsReadOnlySpan()));

        // Verify RFC 6238 8-digit SHA-1 code at t=59s ("94287082") via KeePassVaultProvider
        using (var prov = new KeePassVaultProvider(() => dbPath))
        {
            Assert.True(prov.TryDeriveAndUnwrapUserKey(pwd, out var k64, out _));
            Assert.NotNull(k64);
            using (k64!)
            {
                var snap = prov.LoadMetadata(k64.AsReadOnlySpan());
                Assert.Single(snap.Items);
                Assert.True(snap.Items[0].HasTotp);

                var totp = prov.DecryptSecretField(entryUuid, SecretFieldKind.TotpCode, k64.AsReadOnlySpan(), t59);
                Assert.True(totp.Succeeded);
                Assert.NotNull(totp.ValueChars);
                using (totp.ValueChars!)
                {
                    Assert.Equal("94287082", new string(totp.ValueChars.AsReadOnlyCharSpan()));
                }

                // Update entry twice so <History> accumulates protected historical passwords
                using var edit1 = new VaultItemDraft
                {
                    Id = entryUuid,
                    Name = "Legacy TimeOtp Entry",
                    Username = "alice",
                    PasswordChars = SecretBuffer.FromChars("NewPass2")
                };
                Assert.True((await prov.UpdateItemAsync(edit1, k64.AsReadOnlySpan().ToArray())).Succeeded);
            }
        }

        // Read back raw KdbxDatabase to verify memory-safety + preserved elements + binary attachment + history
        byte[] reloadedBytes = File.ReadAllBytes(dbPath);
        var (hdr2, _) = Kdbx4Codec.ParseOuterHeader(reloadedBytes);
        using var tKey2 = Kdbx4Codec.DeriveTransformedKey(comp.AsReadOnlySpan(), hdr2.KdfParams);
        using var db2 = Kdbx4Codec.ReadDatabase(reloadedBytes, tKey2.AsReadOnlySpan());

        Assert.Single(db2.Binaries);
        Assert.Equal([0xDE, 0xAD, 0xBE, 0xEF], db2.Binaries[0].Data);

        var reloadedEntry = db2.XmlDoc.Root!.Element("Root")!.Element("Group")!.Element("Entry")!;
        Assert.Equal("PreserveMe", reloadedEntry.Element("CustomPluginTag")?.Value);
        Assert.Equal("KeePassXC", reloadedEntry.Element("CustomPluginTag")?.Attribute("Vendor")?.Value);
        Assert.Equal("{USERNAME}{TAB}{PASSWORD}{ENTER}", reloadedEntry.Element("AutoType")?.Element("DefaultSequence")?.Value);
        Assert.Equal("androidapp://test", reloadedEntry.Element("CustomData")?.Element("Item")?.Element("Value")?.Value);

        // Memory-safety: every <Value Protected="True"> element in the DOM must hold string.Empty!
        var protectedElems = db2.XmlDoc.Descendants()
            .Where(e => e.Name.LocalName == "Value" && KdbxDatabase.IsProtectedElement(e))
            .ToList();
        Assert.True(protectedElems.Count >= 2); // Current Password + History Password
        foreach (var pe in protectedElems)
        {
            Assert.Equal(string.Empty, pe.Value);
        }

        // Verify History preserved the old password "OldPass1" inside ProtectedValues
        var histEntry = reloadedEntry.Element("History")?.Element("Entry");
        Assert.NotNull(histEntry);
        var histPwdEl = histEntry!.Elements("String")
            .First(s => s.Element("Key")?.Value == "Password")
            .Element("Value")!;
        using var histPlain = db2.ExtractProtectedValue(histPwdEl);
        Assert.NotNull(histPlain);
        Assert.Equal("OldPass1", Encoding.UTF8.GetString(histPlain!.AsReadOnlySpan()));
    }
}
