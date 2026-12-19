# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Helpers split out of :mod:`meho_backplane.operations.dispatcher`.

The dispatcher file grew past 5,000 lines. Its pure helpers (they read only
their arguments) move here a group at a time; the dispatcher imports them
back, so old import paths keep working.
"""
