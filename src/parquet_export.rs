use crate::atomic_output::AtomicOutput;
use crate::jaccard::JaccardSimilarity;
use crate::BinaryFeatures;
use anyhow::{Context, Result};
use arrow::array::{Array, Float64Array, StringArray, StringBuilder};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use parquet::file::properties::WriterProperties;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufWriter, Write as _};
use std::path::Path;
use std::sync::Arc;

const PARQUET_BATCH_ROWS: usize = 65_536;

pub struct ParquetExporter {
    writer_properties: WriterProperties,
}

#[derive(Debug, Clone)]
pub struct ComparisonResult {
    pub binary1: String,
    pub binary2: String,
    pub binary1_path: String,
    pub binary2_path: String,
    pub similarity: JaccardSimilarity,
}

impl ParquetExporter {
    pub fn new() -> Self {
        let writer_properties = WriterProperties::builder()
            .set_compression(parquet::basic::Compression::SNAPPY)
            .build();

        Self { writer_properties }
    }

    pub fn export_results(&self, results: &[ComparisonResult], output_path: &str) -> Result<()> {
        let schema = self.create_schema();

        let mut output = AtomicOutput::new(Path::new(output_path))
            .context("Failed to create temporary output")?;

        let mut buf_writer = BufWriter::new(output.file_mut());
        let mut writer = ArrowWriter::try_new(
            &mut buf_writer,
            schema.clone(),
            Some(self.writer_properties.clone()),
        )
        .context("Failed to create Arrow writer")?;

        if results.is_empty() {
            let empty_batch = self.create_record_batch(&[], &schema)?;
            writer
                .write(&empty_batch)
                .context("Failed to write record batch")?;
        } else {
            for chunk in results.chunks(PARQUET_BATCH_ROWS) {
                let record_batch = self.create_record_batch(chunk, &schema)?;
                writer
                    .write(&record_batch)
                    .context("Failed to write record batch")?;
            }
        }

        writer.close().context("Failed to close writer")?;
        buf_writer.flush().context("Failed to flush output")?;
        drop(buf_writer);
        output.commit().context("Failed to publish report")?;

        Ok(())
    }

    pub(crate) fn export_pairwise_results(
        &self,
        binaries: &[BinaryFeatures],
        pairs: &[(usize, usize, JaccardSimilarity)],
        output_path: &str,
    ) -> Result<()> {
        let schema = self.create_schema();

        let mut output = AtomicOutput::new(Path::new(output_path))
            .context("Failed to create temporary output")?;

        let mut buf_writer = BufWriter::new(output.file_mut());
        let mut writer = ArrowWriter::try_new(
            &mut buf_writer,
            schema.clone(),
            Some(self.writer_properties.clone()),
        )
        .context("Failed to create Arrow writer")?;

        if pairs.is_empty() {
            let empty_batch = self.create_record_batch(&[], &schema)?;
            writer
                .write(&empty_batch)
                .context("Failed to write record batch")?;
        } else {
            // Pre-escape each binary path once instead of re-escaping O(N^2) times.
            let json_paths: Vec<String> = binaries
                .iter()
                .map(|b| serde_json::to_string(&b.path))
                .collect::<std::result::Result<_, _>>()?;
            for chunk in pairs.chunks(PARQUET_BATCH_ROWS) {
                let record_batch =
                    self.create_pairwise_record_batch(binaries, &json_paths, chunk, &schema)?;
                writer
                    .write(&record_batch)
                    .context("Failed to write record batch")?;
            }
        }

        writer.close().context("Failed to close writer")?;
        buf_writer.flush().context("Failed to flush output")?;
        drop(buf_writer);
        output.commit().context("Failed to publish report")?;

        Ok(())
    }

    fn create_schema(&self) -> Arc<Schema> {
        let fields = vec![
            Field::new("binary1", DataType::Utf8, false),
            Field::new("binary2", DataType::Utf8, false),
            Field::new("binary_pair", DataType::Utf8, false),
            Field::new("jaccard_index", DataType::Float64, false),
            Field::new("chunk_4_similarity", DataType::Float64, false),
            Field::new("chunk_16_similarity", DataType::Float64, false),
            Field::new("chunk_8_similarity", DataType::Float64, false),
            Field::new("binary1_path", DataType::Utf8, false),
            Field::new("binary2_path", DataType::Utf8, false),
        ];

        Arc::new(Schema::new(fields))
    }

    fn create_pairwise_record_batch(
        &self,
        binaries: &[BinaryFeatures],
        json_paths: &[String],
        pairs: &[(usize, usize, JaccardSimilarity)],
        schema: &Arc<Schema>,
    ) -> Result<RecordBatch> {
        let len = pairs.len();
        let mut binary1_names = Vec::with_capacity(len);
        let mut binary2_names = Vec::with_capacity(len);
        let mut binary_pairs = StringBuilder::with_capacity(len, len * 64);
        let mut pair_buf = String::with_capacity(128);
        let mut jaccard_indices = Vec::with_capacity(len);
        let mut chunk_4_similarities = Vec::with_capacity(len);
        let mut chunk_16_similarities = Vec::with_capacity(len);
        let mut chunk_8_similarities = Vec::with_capacity(len);
        let mut binary1_paths = Vec::with_capacity(len);
        let mut binary2_paths = Vec::with_capacity(len);

        for (first, second, similarity) in pairs {
            let left = &binaries[*first];
            let right = &binaries[*second];
            binary1_names.push(left.name.as_str());
            binary2_names.push(right.name.as_str());
            pair_buf.clear();
            let _ = write!(pair_buf, "[{},{}]", json_paths[*first], json_paths[*second]);
            binary_pairs.append_value(&pair_buf);
            jaccard_indices.push(similarity.overall_similarity);
            chunk_4_similarities.push(similarity.chunk_4_similarity);
            chunk_16_similarities.push(similarity.chunk_16_similarity);
            chunk_8_similarities.push(similarity.chunk_8_similarity);
            binary1_paths.push(left.path.as_str());
            binary2_paths.push(right.path.as_str());
        }

        let columns: Vec<Arc<dyn Array>> = vec![
            Arc::new(StringArray::from(binary1_names)),
            Arc::new(StringArray::from(binary2_names)),
            Arc::new(binary_pairs.finish()),
            Arc::new(Float64Array::from(jaccard_indices)),
            Arc::new(Float64Array::from(chunk_4_similarities)),
            Arc::new(Float64Array::from(chunk_16_similarities)),
            Arc::new(Float64Array::from(chunk_8_similarities)),
            Arc::new(StringArray::from(binary1_paths)),
            Arc::new(StringArray::from(binary2_paths)),
        ];

        RecordBatch::try_new(schema.clone(), columns).context("Failed to create record batch")
    }

    fn create_record_batch(
        &self,
        results: &[ComparisonResult],
        schema: &Arc<Schema>,
    ) -> Result<RecordBatch> {
        let len = results.len();
        let mut binary1_names = Vec::with_capacity(len);
        let mut binary2_names = Vec::with_capacity(len);
        let mut binary_pairs = Vec::with_capacity(len);
        let mut jaccard_indices = Vec::with_capacity(len);
        let mut chunk_4_similarities = Vec::with_capacity(len);
        let mut chunk_16_similarities = Vec::with_capacity(len);
        let mut chunk_8_similarities = Vec::with_capacity(len);
        let mut binary1_paths = Vec::with_capacity(len);
        let mut binary2_paths = Vec::with_capacity(len);

        for result in results {
            let similarity = &result.similarity;
            binary1_names.push(result.binary1.as_str());
            binary2_names.push(result.binary2.as_str());
            binary_pairs.push(serde_json::to_string(&[
                &result.binary1_path,
                &result.binary2_path,
            ])?);
            jaccard_indices.push(similarity.overall_similarity);
            chunk_4_similarities.push(similarity.chunk_4_similarity);
            chunk_16_similarities.push(similarity.chunk_16_similarity);
            chunk_8_similarities.push(similarity.chunk_8_similarity);
            binary1_paths.push(result.binary1_path.as_str());
            binary2_paths.push(result.binary2_path.as_str());
        }

        let columns: Vec<Arc<dyn Array>> = vec![
            Arc::new(StringArray::from(binary1_names)),
            Arc::new(StringArray::from(binary2_names)),
            Arc::new(StringArray::from(binary_pairs)),
            Arc::new(Float64Array::from(jaccard_indices)),
            Arc::new(Float64Array::from(chunk_4_similarities)),
            Arc::new(Float64Array::from(chunk_16_similarities)),
            Arc::new(Float64Array::from(chunk_8_similarities)),
            Arc::new(StringArray::from(binary1_paths)),
            Arc::new(StringArray::from(binary2_paths)),
        ];

        RecordBatch::try_new(schema.clone(), columns).context("Failed to create record batch")
    }

    pub fn export_detailed_results(
        &self,
        results: &[ComparisonResult],
        metadata: &[(&str, &str)],
        output_path: &str,
    ) -> Result<()> {
        let schema = self.create_detailed_schema(metadata);

        let mut output = AtomicOutput::new(Path::new(output_path))
            .context("Failed to create temporary output")?;

        let mut buf_writer = BufWriter::new(output.file_mut());
        let mut writer = ArrowWriter::try_new(
            &mut buf_writer,
            schema.clone(),
            Some(self.writer_properties.clone()),
        )
        .context("Failed to create Arrow writer")?;

        let timestamp = chrono::Utc::now().to_rfc3339();
        if results.is_empty() {
            let empty_batch = self.create_detailed_record_batch(&[], &schema, &timestamp)?;
            writer
                .write(&empty_batch)
                .context("Failed to write record batch")?;
        } else {
            for chunk in results.chunks(PARQUET_BATCH_ROWS) {
                let record_batch = self.create_detailed_record_batch(chunk, &schema, &timestamp)?;
                writer
                    .write(&record_batch)
                    .context("Failed to write record batch")?;
            }
        }

        writer.close().context("Failed to close writer")?;
        buf_writer.flush().context("Failed to flush output")?;
        drop(buf_writer);
        output.commit().context("Failed to publish report")?;

        Ok(())
    }

    fn create_detailed_schema(&self, metadata: &[(&str, &str)]) -> Arc<Schema> {
        let fields = vec![
            Field::new("binary_name", DataType::Utf8, false),
            Field::new("binary_path", DataType::Utf8, false),
            Field::new("chunk_4_similarity", DataType::Float64, false),
            Field::new("chunk_16_similarity", DataType::Float64, false),
            Field::new("chunk_8_similarity", DataType::Float64, false),
            Field::new("overall_similarity", DataType::Float64, false),
            Field::new("analysis_timestamp", DataType::Utf8, false),
            Field::new("analyzer_version", DataType::Utf8, false),
        ];

        let meta_map: HashMap<String, String> = metadata
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        Arc::new(Schema::new_with_metadata(fields, meta_map))
    }

    fn create_detailed_record_batch(
        &self,
        results: &[ComparisonResult],
        schema: &Arc<Schema>,
        timestamp: &str,
    ) -> Result<RecordBatch> {
        let len = results.len();
        let mut binary_names = Vec::with_capacity(len);
        let mut binary_paths = Vec::with_capacity(len);
        let mut chunk_4_similarities = Vec::with_capacity(len);
        let mut chunk_16_similarities = Vec::with_capacity(len);
        let mut chunk_8_similarities = Vec::with_capacity(len);
        let mut overall_similarities = Vec::with_capacity(len);
        let mut timestamps = Vec::with_capacity(len);
        let mut versions = Vec::with_capacity(len);

        let version = env!("CARGO_PKG_VERSION");

        for result in results {
            let similarity = &result.similarity;
            binary_names.push(result.binary2.as_str());
            binary_paths.push(result.binary2_path.as_str());
            chunk_4_similarities.push(similarity.chunk_4_similarity);
            chunk_16_similarities.push(similarity.chunk_16_similarity);
            chunk_8_similarities.push(similarity.chunk_8_similarity);
            overall_similarities.push(similarity.overall_similarity);
            timestamps.push(timestamp);
            versions.push(version);
        }

        let columns: Vec<Arc<dyn Array>> = vec![
            Arc::new(StringArray::from(binary_names)),
            Arc::new(StringArray::from(binary_paths)),
            Arc::new(Float64Array::from(chunk_4_similarities)),
            Arc::new(Float64Array::from(chunk_16_similarities)),
            Arc::new(Float64Array::from(chunk_8_similarities)),
            Arc::new(Float64Array::from(overall_similarities)),
            Arc::new(StringArray::from(timestamps)),
            Arc::new(StringArray::from(versions)),
        ];

        RecordBatch::try_new(schema.clone(), columns)
            .context("Failed to create detailed record batch")
    }
}

impl Default for ParquetExporter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn same_named_files_keep_distinct_pair_identities() {
        let exporter = ParquetExporter::new();
        let similarity = JaccardSimilarity {
            chunk_4_similarity: 1.0,
            chunk_16_similarity: 1.0,
            chunk_8_similarity: 1.0,
            overall_similarity: 1.0,
        };
        let results: Vec<_> = [
            ("/a/sample.bin", "/b/sample.bin"),
            ("/a/sample.bin", "/c/sample.bin"),
            ("/b/sample.bin", "/c/sample.bin"),
        ]
        .into_iter()
        .map(|(a, b)| ComparisonResult {
            binary1: "sample.bin".into(),
            binary2: "sample.bin".into(),
            binary1_path: a.into(),
            binary2_path: b.into(),
            similarity: similarity.clone(),
        })
        .collect();
        let batch = exporter
            .create_record_batch(&results, &exporter.create_schema())
            .unwrap();
        let pairs = batch
            .column(2)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let identities: std::collections::HashSet<_> =
            (0..3).map(|index| pairs.value(index)).collect();
        assert_eq!(identities.len(), 3);
        let paths = batch
            .column(7)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(paths.value(0), "/a/sample.bin");
    }

    #[test]
    fn test_export_empty_results() {
        let exporter = ParquetExporter::new();
        let results = vec![];
        let temp_file = NamedTempFile::new().unwrap();
        let output_path = temp_file.path().to_str().unwrap();

        let result = exporter.export_results(&results, output_path);
        assert!(result.is_ok());
    }

    #[test]
    fn test_export_single_result() {
        let exporter = ParquetExporter::new();
        let similarity = JaccardSimilarity {
            chunk_4_similarity: 0.5,
            chunk_16_similarity: 0.6,
            chunk_8_similarity: 0.7,
            overall_similarity: 0.6,
        };
        let results = vec![ComparisonResult {
            binary1: "reference|name.exe".to_string(),
            binary2: "test|name.exe".to_string(),
            binary1_path: "/path/reference".to_string(),
            binary2_path: "/path/test".to_string(),
            similarity,
        }];
        let temp_file = NamedTempFile::new().unwrap();
        let output_path = temp_file.path().to_str().unwrap();

        let result = exporter.export_results(&results, output_path);
        assert!(result.is_ok());

        let schema = exporter.create_schema();
        let batch = exporter.create_record_batch(&results, &schema).unwrap();
        let binary1 = batch
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let binary2 = batch
            .column(1)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(binary1.value(0), "reference|name.exe");
        assert_eq!(binary2.value(0), "test|name.exe");
    }
}
