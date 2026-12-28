using System;
using System.Runtime.InteropServices;
using System.Text;

namespace LAuth
{
    public enum LAuthStatus
    {
        Ok = 0,
        InvalidArg = 1,
        Network = 2,
        Denied = 3,
        Expired = 4,
        Signature = 5,
        HwidMismatch = 6,
        ClockRollback = 7,
        Crypto = 8,
        Storage = 9,
        Integrity = 10,
        NotVerified = 11,
        BufferTooSmall = 12,
        TlsPinMismatch = 13,
        InsecureUrl = 14
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LAuthConfig
    {
        [MarshalAs(UnmanagedType.LPUTF8Str)] public string ApiBaseUrl;
        [MarshalAs(UnmanagedType.LPUTF8Str)] public string ProjectId;
        public IntPtr PublicKey32;
        public IntPtr SecondaryPublicKey32;
        [MarshalAs(UnmanagedType.LPUTF8Str)] public string? TlsSpkiSha256Pin;
        [MarshalAs(UnmanagedType.LPUTF8Str)] public string ClientVersion;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct LAuthSessionInfo
    {
        public int Verified;
        public int FromOfflineCache;
        public int ShouldRefresh;
        public long IssuedAt;
        public long RefreshAfter;
        public long ExpiresAt;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 65)] public string MachineId;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 512)] public string Entitlements;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 4096)] public string FeatureConfig;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string LastError;
    }

    /// <summary>
    /// Drop-in C#/.NET wrapper for the native lauth.dll SDK.
    /// </summary>
    public sealed class LAuthClient : IDisposable
    {
        private const string DllName = "lauth.dll";
        private IntPtr _handle;

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr lauth_create(ref LAuthConfig config);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern void lauth_destroy(IntPtr client);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern LAuthStatus lauth_verify(
            IntPtr client,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string licenseKey,
            out LAuthSessionInfo info);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern LAuthStatus lauth_decrypt_asset(
            IntPtr client,
            byte[] encryptedBlob,
            UIntPtr blobLen,
            out IntPtr outPlaintext,
            out UIntPtr outLen);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern void lauth_secure_free(IntPtr ptr, UIntPtr len);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        private static extern LAuthStatus lauth_heartbeat(IntPtr client);

        public LAuthClient(
            string apiBaseUrl,
            string projectId,
            byte[] publicKey32,
            string clientVersion = "1.0.0",
            uint flags = 7,
            byte[]? secondaryPublicKey32 = null,
            string? tlsSpkiSha256Pin = null)
        {
            if (publicKey32 == null || publicKey32.Length != 32)
                throw new ArgumentException("Ed25519 public key must be 32 bytes.", nameof(publicKey32));

            IntPtr keyPtr = Marshal.AllocHGlobal(32);
            IntPtr key2Ptr = IntPtr.Zero;
            try
            {
                Marshal.Copy(publicKey32, 0, keyPtr, 32);
                if (secondaryPublicKey32 != null && secondaryPublicKey32.Length == 32)
                {
                    key2Ptr = Marshal.AllocHGlobal(32);
                    Marshal.Copy(secondaryPublicKey32, 0, key2Ptr, 32);
                }
                var cfg = new LAuthConfig
                {
                    ApiBaseUrl = apiBaseUrl,
                    ProjectId = projectId,
                    PublicKey32 = keyPtr,
                    SecondaryPublicKey32 = key2Ptr,
                    TlsSpkiSha256Pin = tlsSpkiSha256Pin,
                    ClientVersion = clientVersion,
                    Flags = flags
                };
                _handle = lauth_create(ref cfg);
                if (_handle == IntPtr.Zero)
                    throw new InvalidOperationException("Failed to initialize LAuth native client.");
            }
            finally
            {
                Marshal.Copy(new byte[32], 0, keyPtr, 32);
                Marshal.FreeHGlobal(keyPtr);
                if (key2Ptr != IntPtr.Zero)
                {
                    Marshal.Copy(new byte[32], 0, key2Ptr, 32);
                    Marshal.FreeHGlobal(key2Ptr);
                }
            }
        }

        public (LAuthStatus Status, LAuthSessionInfo Info) Verify(string licenseKey)
        {
            var status = lauth_verify(_handle, licenseKey, out var info);
            return (status, info);
        }

        public LAuthStatus Heartbeat() => lauth_heartbeat(_handle);

        public byte[] DecryptAsset(byte[] encryptedBlob)
        {
            var st = lauth_decrypt_asset(_handle, encryptedBlob, (UIntPtr)encryptedBlob.Length, out IntPtr ptPtr, out UIntPtr ptLen);
            if (st != LAuthStatus.Ok)
                throw new UnauthorizedAccessException($"Asset decryption failed: {st}");

            int len = (int)ptLen;
            var result = new byte[len];
            try
            {
                if (len > 0) Marshal.Copy(ptPtr, result, 0, len);
                return result;
            }
            finally
            {
                lauth_secure_free(ptPtr, ptLen);
            }
        }

        public string DecryptAssetUtf8(byte[] encryptedBlob) => Encoding.UTF8.GetString(DecryptAsset(encryptedBlob));

        public void Dispose()
        {
            if (_handle != IntPtr.Zero)
            {
                lauth_destroy(_handle);
                _handle = IntPtr.Zero;
            }
        }
    }
}
