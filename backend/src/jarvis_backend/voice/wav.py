"""Strict RIFF/WAVE inspection without retaining derived content."""

from __future__ import annotations

from jarvis_backend.voice.contracts import WavMetadata
from jarvis_backend.voice.errors import MalformedWavError, VoiceDurationError

MINIMUM_DURATION_MS = 250
MAXIMUM_DURATION_MS = 60_000
_RIFF_HEADER_BYTES = 12
_CHUNK_HEADER_BYTES = 8
_PCM_FORMAT = 1
_SUPPORTED_BITS_PER_SAMPLE = frozenset({8, 16, 24, 32})


def inspect_wav(audio: bytes) -> WavMetadata:
    """Validate a bounded PCM RIFF/WAVE recording and calculate its duration."""

    if len(audio) < _RIFF_HEADER_BYTES:
        raise MalformedWavError
    if audio[:4] != b"RIFF" or audio[8:12] != b"WAVE":
        raise MalformedWavError

    declared_size = int.from_bytes(audio[4:8], byteorder="little", signed=False)
    if declared_size + 8 != len(audio):
        raise MalformedWavError

    format_values: tuple[int, int, int, int, int, int] | None = None
    data_size = 0
    offset = _RIFF_HEADER_BYTES
    while offset < len(audio):
        if offset + _CHUNK_HEADER_BYTES > len(audio):
            raise MalformedWavError

        chunk_id = audio[offset : offset + 4]
        chunk_size = int.from_bytes(
            audio[offset + 4 : offset + 8], byteorder="little", signed=False
        )
        chunk_start = offset + _CHUNK_HEADER_BYTES
        chunk_end = chunk_start + chunk_size
        if chunk_end > len(audio):
            raise MalformedWavError

        if chunk_id == b"fmt " and format_values is None:
            if chunk_size < 16:
                raise MalformedWavError
            format_values = _read_pcm_format(audio[chunk_start : chunk_start + 16])
        elif chunk_id == b"data":
            data_size += chunk_size

        offset = chunk_end + (chunk_size % 2)
        if offset > len(audio):
            raise MalformedWavError

    if offset != len(audio) or format_values is None or data_size == 0:
        raise MalformedWavError

    audio_format, channels, sample_rate, byte_rate, block_align, bits = format_values
    expected_block_align = channels * (bits // 8)
    if (
        audio_format != _PCM_FORMAT
        or channels not in {1, 2}
        or not 8_000 <= sample_rate <= 192_000
        or bits not in _SUPPORTED_BITS_PER_SAMPLE
        or block_align != expected_block_align
        or byte_rate != sample_rate * block_align
    ):
        raise MalformedWavError

    duration_numerator = data_size * 1_000
    if (
        duration_numerator < byte_rate * MINIMUM_DURATION_MS
        or duration_numerator > byte_rate * MAXIMUM_DURATION_MS
    ):
        raise VoiceDurationError

    duration_ms = (duration_numerator + (byte_rate // 2)) // byte_rate
    return WavMetadata(
        duration_ms=duration_ms,
        sample_rate_hz=sample_rate,
        channels=channels,
        bits_per_sample=bits,
    )


def _read_pcm_format(chunk: bytes) -> tuple[int, int, int, int, int, int]:
    return (
        int.from_bytes(chunk[0:2], "little"),
        int.from_bytes(chunk[2:4], "little"),
        int.from_bytes(chunk[4:8], "little"),
        int.from_bytes(chunk[8:12], "little"),
        int.from_bytes(chunk[12:14], "little"),
        int.from_bytes(chunk[14:16], "little"),
    )
