"""
Dynamic primitives that switch between boofuzz and Radamsa

These primitives automatically choose the mutation strategy based on
global configuration, eliminating the need for duplicate fuzzer code.

Usage:
    # Instead of:
    from boofuzz import String

    # Use:
    from oida.fuzz.primitives.dynamic import SmartString
    from oida.fuzz.primitives.smart_string import StringContext

    # Specify context for targeted mutations:
    SmartString("username", "admin", context=StringContext.CREDENTIAL)
    SmartString("path", "/home/user", context=StringContext.PATH)

    # Enable Radamsa globally for even more mutations:
    from oida.fuzz.core.mutation.config import enable_radamsa
    enable_radamsa(mutation_count=500)
"""

import sys
from typing import Callable, Optional

from boofuzz import Bytes as BoofuzzBytes, DWord, Request, Static, Word

from oida.fuzz.core.mutation.config import is_radamsa_enabled, get_radamsa_mutation_count
from oida.fuzz.primitives.smart_string import StringContext


def _outermost_request_render_frame():
    """Frame of the outermost ``Request.render`` on the stack, or None."""
    found = None
    frame = sys._getframe(1)
    while frame is not None:
        if frame.f_code.co_name == "render" and isinstance(frame.f_locals.get("self"), Request):
            found = frame
        frame = frame.f_back
    return found


class _FrameValueMixin:
    """Evaluate ``value_func`` once per rendered frame.

    value_func commonly advances a counter (packet id, sequence number).
    boofuzz renders a field more than once per frame (a Size primitive
    renders its target block before the real render), and also reads
    original_value() for mutation enumeration, repr() and len(). Only
    get_value() (the render path) may call value_func, and at most once
    per outermost Request.render; every other read sees the last value.
    """

    _value_func: Callable
    _empty: object = 0

    def _init_frame_state(self):
        self._rendering = False
        self._frame = None
        self._last = self._empty

    def get_value(self, mutation_context=None):
        self._rendering = True
        try:
            return super().get_value(mutation_context)
        finally:
            self._rendering = False

    def __len__(self):
        return len(self.encode(self._last, None))

    def original_value(self, test_case_context=None):
        if not self._rendering:
            return self._last
        frame = _outermost_request_render_frame()
        if frame is None or frame is not self._frame:
            self._last = self._value_func()
            # Holding the frame keeps its id from being reused by the next one.
            self._frame = frame
        return self._last


class DynamicWord(_FrameValueMixin, Word):
    """Word whose non-fuzzed value comes from a callable at render time.

    When boofuzz is fuzzing this field, mutations work normally.
    When not being fuzzed, value_func() provides the current value, called
    once per rendered frame.
    """

    def __init__(self, name: str, value_func: Callable[[], int], **kwargs):
        super().__init__(name=name, default_value=0, **kwargs)
        self._value_func = value_func
        self._init_frame_state()


class DynamicDWord(_FrameValueMixin, DWord):
    """DWord whose non-fuzzed value comes from a callable at render time.

    When boofuzz is fuzzing this field, mutations work normally.
    When not being fuzzed, value_func() provides the current value, called
    once per rendered frame.
    """

    def __init__(self, name: str, value_func: Callable[[], int], **kwargs):
        super().__init__(name=name, default_value=0, **kwargs)
        self._value_func = value_func
        self._init_frame_state()


class DynamicBytes(_FrameValueMixin, Static):
    """Static whose value comes from a callable at render time.

    Always non-fuzzable (like Static), but the bytes are dynamic and
    value_func is called once per rendered frame.
    """

    _empty = b""

    def __init__(self, name: str, value_func: Callable[[], bytes]):
        super().__init__(name=name, default_value=b"")
        self._value_func = value_func
        self._init_frame_state()


def SmartString(
    name: Optional[str] = None,
    default_value: str = "",
    size: Optional[int] = None,
    padding: bytes = b"\x00",
    encoding: str = "ascii",
    fuzzable: bool = True,
    max_len: Optional[int] = None,
    context: Optional[StringContext] = None,
    radamsa_count: Optional[int] = None,
    radamsa_mutation_count: Optional[int] = None,  # Deprecated alias
    **kwargs,
):
    """
    Smart String primitive with context-aware mutations.

    Uses SmartStringPrimitive which provides:
    - Reduced payload set (no useless web payloads)
    - Format string payloads for memory corruption
    - Context-specific security payloads (path traversal, SSRF, etc.)
    - Limited Radamsa mutations for creativity

    Args:
        name: Field name
        default_value: Default string value
        size: Static size (None for dynamic)
        padding: Padding character
        encoding: String encoding
        fuzzable: Enable/disable fuzzing
        max_len: Maximum length
        context: StringContext enum value. Defaults to GENERIC if not specified.
        radamsa_count: Number of Radamsa mutations (default varies by context)
        radamsa_mutation_count: Deprecated alias for radamsa_count
        **kwargs: Additional arguments passed to underlying primitive

    Returns:
        SmartStringPrimitive instance

    Context types and what they test:
        - PATH: Path traversal, null injection, absolute paths
        - FILENAME: Special chars, reserved names, extension tricks
        - CREDENTIAL: Format strings, length boundaries, bypass attempts
        - IP_ADDRESS: Reserved ranges, SSRF bypass, IPv6
        - PORT: Boundary values (0, 65535, overflow)
        - NUMERIC: Integer boundaries, floats, NaN/Infinity
        - HOSTNAME: IDN, wildcards, label injection
        - COMMAND: Control chars, line injection
        - GENERIC: Format strings, control chars (default)

    Example:
        SmartString("username", "admin", context=StringContext.CREDENTIAL)
        SmartString("path", "/home/user", context=StringContext.PATH)
        SmartString("port", "8080", context=StringContext.PORT)
    """
    # Handle deprecated alias
    if radamsa_mutation_count is not None and radamsa_count is None:
        radamsa_count = radamsa_mutation_count

    # Import here to avoid circular imports
    from oida.fuzz.primitives.smart_string import SmartStringPrimitive

    return SmartStringPrimitive(
        name=name,
        default_value=default_value,
        size=size,
        padding=padding,
        encoding=encoding,
        fuzzable=fuzzable,
        max_len=max_len,
        context=context,
        radamsa_count=radamsa_count,
        **kwargs,
    )


def SmartBytes(
    name: Optional[str] = None,
    default_value: bytes = b"",
    size: Optional[int] = None,
    padding: bytes = b"\x00",
    fuzzable: bool = True,
    max_len: Optional[int] = None,
    radamsa_mutation_count: Optional[int] = None,
    **kwargs,
):
    """
    Smart Bytes primitive that switches between boofuzz and Radamsa

    Args:
        name: Field name
        default_value: Default bytes value
        size: Static size (None for dynamic)
        padding: Padding bytes
        fuzzable: Enable/disable fuzzing
        max_len: Maximum length
        radamsa_mutation_count: Override global mutation count (Radamsa mode only)
        **kwargs: Additional arguments

    Returns:
        Either BoofuzzBytes or RadamsaBytes instance

    Note:
        min_len is not supported by boofuzz Bytes and will be ignored.
    """
    # Remove min_len if passed - boofuzz Bytes doesn't support it
    kwargs.pop("min_len", None)

    # RadamsaBytes has no concept of a fixed field size / padding-to-size -
    # its mutations() only ever truncates to max_len. A caller asking for a
    # static `size` (with `padding` only ever meaningful alongside `size`)
    # cannot have that contract honoured on the radamsa path, so fall back
    # to the boofuzz-backed primitive rather than silently dropping it.
    if is_radamsa_enabled() and size is None:
        # Use radamsa-style mutations (native implementation)
        from oida.fuzz.primitives.radamsa_primitives import RadamsaBytes

        mutation_count = (
            radamsa_mutation_count
            if radamsa_mutation_count is not None
            else get_radamsa_mutation_count()
        )

        return RadamsaBytes(
            name=name,
            default_value=default_value,
            mutation_count=mutation_count,
            max_len=max_len,
            fuzzable=fuzzable,
            **kwargs,
        )

    # Use boofuzz default
    return BoofuzzBytes(
        name=name,
        default_value=default_value,
        size=size,
        padding=padding,
        fuzzable=fuzzable,
        max_len=max_len,
        **kwargs,
    )


# Convenience aliases
s_smart_string = SmartString
s_smart_bytes = SmartBytes
