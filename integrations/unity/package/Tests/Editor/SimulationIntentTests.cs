using System;
using System.Text;
using NUnit.Framework;
using Unity.Collections;

namespace Rakshas.Yukki.Tests
{
    public class SimulationIntentTests
    {
        [Test]
        public void MatchesRustWireContract()
        {
            using (var data = new NativeArray<double>(new double[] { 1.5, -2 }, Allocator.Temp))
            {
                string wire = Encoding.UTF8.GetString(SimulationIntent.Encode("scene-1", 7, AcceleratorHint.Gpu, data));
                Assert.AreEqual("{\"schema_version\":1,\"task_id\":\"scene-1\",\"type_id\":7,\"accelerator\":\"gpu\",\"values\":[1.5,-2]}", wire);
            }
        }

        [Test]
        public void DecodesBigEndianResultAndRejectsNonFiniteBeforeWrites()
        {
            using (var result = new NativeArray<double>(new double[] { 9, 9 }, Allocator.Temp))
            {
                var bad = new byte[] { 0x40, 0x0c, 0, 0, 0, 0, 0, 0, 0x7f, 0xf0, 0, 0, 0, 0, 0, 0 };
                Assert.Throws<ArgumentException>(() => SimulationIntent.DecodeResult(bad, result));
                Assert.AreEqual(9d, result[0]);
                var good = new byte[] { 0x40, 0x0c, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0 };
                SimulationIntent.DecodeResult(good, result);
                Assert.AreEqual(3.5d, result[0]);
                Assert.AreEqual(-2d, result[1]);
            }
        }

        [Test]
        public void RejectsUnboundedAndInvalidInput()
        {
            using (var data = new NativeArray<double>(new double[] { double.NaN }, Allocator.Temp))
            using (var oversized = new NativeArray<double>(4097, Allocator.Temp))
            {
                Assert.Throws<ArgumentException>(() => SimulationIntent.Encode("x", 1, AcceleratorHint.Auto, data));
                Assert.Throws<ArgumentException>(() => SimulationIntent.Encode("x", 1, AcceleratorHint.Auto, oversized));
            }
        }
    }
}
