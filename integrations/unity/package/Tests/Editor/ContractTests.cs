using System;
using System.Globalization;
using System.Text;
using NUnit.Framework;

namespace Rakshas.Yukki.Tests
{
    public class ObservationTests
    {
        [Test]
        public void PreservesMissingValuesAndInvariantNumbers()
        {
            var original = CultureInfo.CurrentCulture;
            try
            {
                CultureInfo.CurrentCulture = new CultureInfo("fr-FR");
                string json = Encoding.UTF8.GetString(ObservationClient.EncodeObservation(
                    "scene-1", 7, 1000, new double?[] { 1.5, null, 3 }));
                Assert.AreEqual("{\"schema_version\":1,\"source_id\":\"scene-1\",\"sequence\":7,\"timestamp_unix_ms\":1000,\"values\":[1.5,null,3]}\n", json);
            }
            finally { CultureInfo.CurrentCulture = original; }
        }

        [Test]
        public void RejectsInvalidInputs()
        {
            Assert.Throws<ArgumentException>(() => ObservationClient.EncodeObservation("../x", 1, 1, new double?[] { 1 }));
            Assert.Throws<ArgumentException>(() => ObservationClient.EncodeObservation("x", 1, 1, new double?[33]));
            Assert.Throws<ArgumentException>(() => ObservationClient.EncodeObservation("x", 1, 1, new double?[] { double.NaN }));
            Assert.Throws<ArgumentException>(() => new ObservationClient("http://example.com", "secret"));
            Assert.Throws<ArgumentException>(() => new ObservationClient("https://example.com", "bad\r\nheader"));
        }

        [Test]
        public void UsesExistingGatewayRouteAndNoRedirect()
        {
            var client = new ObservationClient("http://127.0.0.1:8080", "test-token");
            using (var request = client.CreateUpload("scene-1", 1, 1000, new double?[] { 2 }))
            {
                Assert.AreEqual("http://127.0.0.1:8080/v1/data-streams/scene-1/observations", request.url);
                Assert.AreEqual("POST", request.method);
                Assert.AreEqual("Bearer test-token", request.GetRequestHeader("Authorization"));
                Assert.AreEqual(0, request.redirectLimit);
                Assert.AreEqual(5, request.timeout);
            }
        }
    }
}
