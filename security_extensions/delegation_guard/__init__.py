"""Provenance-bound delegation: scoped, single-use delegation tokens between NLIP agents."""

from .guard import DelegationGuard
from .scope import ScopePolicy, ScopeResult
from .shopping import ShoppingScopePolicy

__all__ = ["DelegationGuard", "ScopePolicy", "ScopeResult", "ShoppingScopePolicy"]
