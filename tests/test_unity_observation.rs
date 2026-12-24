//! Contract check for the Unity SDK's schema-v1 wire record.
use yukkios::stream_observation::ObservationStore;

#[test]
fn unity_observation_preserves_missing_dimensions() {
    let bytes = b"{\"schema_version\":1,\"source_id\":\"scene-1\",\"sequence\":7,\"timestamp_unix_ms\":1000,\"values\":[1.5,null,3]}\n";
    let store = ObservationStore::new();
    let descriptor = store.ingest_ndjson("scene-1", bytes).unwrap();
    assert_eq!(descriptor.dimensions, 3);
    assert_eq!(descriptor.latest_sequence, Some(7));
    assert!(store.ingest_ndjson("scene-1", bytes).is_err());
    let range = store.read("scene-1", 0, 1).unwrap();
    assert_eq!(range.records[0].values, vec![Some(1.5), None, Some(3.0)]);
}
