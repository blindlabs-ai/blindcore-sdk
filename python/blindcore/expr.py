"""Backward-compatible re-export shim for `blindcore.expr`."""

from __future__ import annotations

from .frame.expr import AggExpr, Expr, col, lit, where

__all__ = ["AggExpr", "Expr", "col", "lit", "where"]
