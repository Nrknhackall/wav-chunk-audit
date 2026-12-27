# WAV Chunk Audit

Inspect a local RIFF/WAVE file's declared size, chunk boundaries, odd-sized chunk padding, and presence of `fmt ` and `data` chunks. The file is read only; the auditor seeks across chunk payloads without loading or decoding the audio data.

```powershell
python wav_chunk_audit.py recording.wav
```

Requires Python 3.10+ and the standard library only. Exit status is 0 when the structure passes, 1 when issues are found, and 2 when the file cannot be read.

Run tests with `python -m unittest discover -s tests -v`.
