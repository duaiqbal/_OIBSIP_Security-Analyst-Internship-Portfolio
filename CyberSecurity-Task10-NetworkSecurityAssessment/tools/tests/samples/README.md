# Sample data

Every file in this folder is hand-made sample data, not real scan output.
The files exist only to test `tools/build_register.py`.

- File names start with `sample_`.
- XML samples start with the comment `<!-- SAMPLE DATA: hand-made, not real scan output -->`.
- CSV samples have no comment line, because a comment would break the column-count check. They are labelled by the `sample_` prefix and this README.
- Addresses come from the lab range 192.168.56.0/24 only.

## Nikto samples

The Nikto samples (`sample_nikto_*.csv`) use the placeholder width of `NIKTO_COLUMNS` (1 column) until the real Nikto CSV header is confirmed. Once the real Nikto CSV header and `nikto -Version` output are supplied, `NIKTO_COLUMNS` is set from them and these samples are regenerated at the real width, still with hand-made values.
