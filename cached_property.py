"""TcEx Framework Module"""

from collections.abc import Callable
from functools import cached_property as functool_cached_property
from typing import ClassVar, Generic, TypeVar

R = TypeVar('R')


class cached_property(functool_cached_property, Generic[R]):  # noqa: N801
    """Customized cached_property."""

    instances: ClassVar = []

    def __init__(self, func: Callable[..., R]):
        """Initialize instance properties."""
        super().__init__(func)

    # intentional, correct-by-design stricter override (returns R instead of cached_property)
    def __get__(self, instance, owner=None) -> R:  # ty: ignore[invalid-method-override]
        """Override method."""
        # a class-level read passes instance=None; there is nothing to track in that case
        if instance is not None:
            self.instances.append(instance)
        return super().__get__(instance, owner)

    @staticmethod
    def _reset():
        """Reset cache"""
        # iterate copies so deleting from __dict__ (or tracking new instances) cannot raise
        for i in list(cached_property.instances):
            if i is None or not hasattr(i, '__dict__'):
                continue
            for key, value in list(i.__dict__.items()):
                if isinstance(value, cached_property):
                    del i.__dict__[key]
