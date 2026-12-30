"""Thin mitmdump scriptloader shim importing bl_proxy.addon as an installed package module."""

from bl_proxy.addon import BreachLabProxyAddon

addons = [BreachLabProxyAddon()]

__all__ = ["addons"]
