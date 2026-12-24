using System;
using System.Globalization;
using System.Text;
using UnityEngine.Networking;

namespace Rakshas.Yukki
{
    public sealed class ObservationClient
    {
        private readonly Uri origin;
        private readonly string token;

        // HTTP is permitted only for a local development gateway.
        public ObservationClient(string gatewayOrigin, string bearerToken)
        {
            if (!Uri.TryCreate(gatewayOrigin, UriKind.Absolute, out var uri) ||
                (uri.Scheme != "https" && !(uri.Scheme == "http" &&
                    (uri.Host == "127.0.0.1" || uri.Host == "[::1]"))) ||
                uri.AbsolutePath != "/" || uri.Query.Length != 0 ||
                uri.Fragment.Length != 0 || uri.UserInfo.Length != 0)
                throw new ArgumentException("Use an HTTPS gateway origin or numeric HTTP loopback.");
            if (string.IsNullOrEmpty(bearerToken) || bearerToken.Length > 4096)
                throw new ArgumentException("Invalid gateway token.");
            foreach (char c in bearerToken)
                if (c < 33 || c > 126)
                    throw new ArgumentException("Invalid gateway token.");
            origin = uri;
            token = bearerToken;
        }

        private static void CheckSource(string source)
        {
            if (string.IsNullOrEmpty(source) || source.Length > 128 ||
                source == "." || source == "..")
                throw new ArgumentException("Invalid stream ID.");
            foreach (char c in source)
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
                    throw new ArgumentException("Invalid stream ID.");
        }

        // Source IDs match the gateway path alphabet, so they need no JSON escaping.
        // Nullable values preserve the server's missing-dimension semantics.
        public static byte[] EncodeObservation(string source, ulong sequence,
            ulong timestampUnixMs, double?[] values)
        {
            CheckSource(source);
            if (values == null || values.Length < 1 || values.Length > 32)
                throw new ArgumentException("Expected 1 to 32 dimensions.");
            var b = new StringBuilder(1024);
            b.Append("{\"schema_version\":1,\"source_id\":\"").Append(source)
                .Append("\",\"sequence\":").Append(sequence.ToString(CultureInfo.InvariantCulture))
                .Append(",\"timestamp_unix_ms\":").Append(timestampUnixMs.ToString(CultureInfo.InvariantCulture))
                .Append(",\"values\":[");
            for (int i = 0; i < values.Length; i++)
            {
                if (i != 0) b.Append(',');
                if (!values[i].HasValue) { b.Append("null"); continue; }
                double x = values[i].Value;
                if (double.IsNaN(x) || double.IsInfinity(x))
                    throw new ArgumentException("Non-finite observation.");
                b.Append(x.ToString("R", CultureInfo.InvariantCulture));
            }
            b.Append("]}\n");
            return Encoding.UTF8.GetBytes(b.ToString());
        }

        // Caller owns and disposes the request. SendWebRequest is asynchronous.
        // No download handler is attached: use status 202, not unbounded response data.
        public UnityWebRequest CreateUpload(string source, ulong sequence,
            ulong timestampUnixMs, double?[] values)
        {
#if UNITY_WEBGL && !UNITY_EDITOR
            throw new PlatformNotSupportedException("Do not deploy gateway bearer credentials in WebGL.");
#else
            byte[] data = EncodeObservation(source, sequence, timestampUnixMs, values);
            var endpoint = new Uri(origin, "v1/data-streams/" + source + "/observations");
            var request = new UnityWebRequest(endpoint.AbsoluteUri, "POST");
            try
            {
                request.uploadHandler = new UploadHandlerRaw(data);
                request.uploadHandler.contentType = "application/x-ndjson";
                request.SetRequestHeader("Authorization", "Bearer " + token);
                request.redirectLimit = 0;
                request.timeout = 5;
                return request;
            }
            catch
            {
                request.Dispose();
                throw;
            }
#endif
        }
    }
}
