using System;
using System.Globalization;
using System.Text;
using Unity.Collections;

namespace Rakshas.Yukki
{
    public enum AcceleratorHint { Auto, Cpu, Gpu, Npu, None }

    /// <summary>Portable request data, not a local VCF handle or execution authorization.</summary>
    public static class SimulationIntent
    {
        public const int MaxValues = 4096;
        public const int MaxBytes = 128 * 1024;

        public static byte[] Encode(string taskId, uint typeId, AcceleratorHint hint,
            NativeArray<double> values)
        {
            if (!values.IsCreated || values.Length < 1 || values.Length > MaxValues)
                throw new ArgumentException("Expected 1..4096 completed job values.");
            if (string.IsNullOrEmpty(taskId) || taskId.Length > 128 || typeId == 0)
                throw new ArgumentException("Invalid task or type ID.");
            foreach (char c in taskId)
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-'))
                    throw new ArgumentException("Invalid task ID.");
            string accelerator;
            switch (hint)
            {
                case AcceleratorHint.Auto: accelerator = "auto"; break;
                case AcceleratorHint.Cpu: accelerator = "cpu"; break;
                case AcceleratorHint.Gpu: accelerator = "gpu"; break;
                case AcceleratorHint.Npu: accelerator = "npu"; break;
                case AcceleratorHint.None: accelerator = "none"; break;
                default: throw new ArgumentException("Invalid accelerator hint.");
            }

            // Call only after JobHandle.Complete and a successful job status.
            var json = new StringBuilder(256);
            json.Append("{\"schema_version\":1,\"task_id\":\"").Append(taskId)
                .Append("\",\"type_id\":").Append(typeId.ToString(CultureInfo.InvariantCulture))
                .Append(",\"accelerator\":\"").Append(accelerator).Append("\",\"values\":[");
            for (int i = 0; i < values.Length; i++)
            {
                double value = values[i];
                if (double.IsNaN(value) || double.IsInfinity(value))
                    throw new ArgumentException("Non-finite simulation value.");
                if (i > 0) json.Append(',');
                json.Append(value.ToString("R", CultureInfo.InvariantCulture));
            }
            json.Append("]}");
            byte[] bytes = Encoding.UTF8.GetBytes(json.ToString());
            if (bytes.Length > MaxBytes) throw new InvalidOperationException("Intent exceeds byte bound.");
            return bytes;
        }

        // Accept only a trusted, correlated successful broker response. The host
        // transports backend/status metadata separately; bytes imply no placement.
        public static void DecodeResult(byte[] packed, NativeArray<double> destination)
        {
            if (packed == null || packed.Length == 0 || packed.Length > MaxValues * 8 ||
                packed.Length % 8 != 0 || !destination.IsCreated ||
                destination.Length != packed.Length / 8)
                throw new ArgumentException("Invalid model result length.");
            // Validate everything before changing any output element.
            for (int i = 0; i < destination.Length; i++)
            {
                double value = ReadValue(packed, i * 8);
                if (double.IsNaN(value) || double.IsInfinity(value))
                    throw new ArgumentException("Non-finite model result.");
            }
            for (int i = 0; i < destination.Length; i++)
                destination[i] = ReadValue(packed, i * 8);
        }

        private static double ReadValue(byte[] packed, int offset)
        {
            ulong bits = 0;
            for (int i = 0; i < 8; i++) bits = (bits << 8) | packed[offset + i];
            return BitConverter.Int64BitsToDouble(unchecked((long)bits));
        }
    }
}
