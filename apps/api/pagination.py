"""Pagination for API list endpoints.

DRF has no project-wide default pagination (list endpoints opt in explicitly),
so this class is attached per view. Page-number based, with a bounded page
size: the client may request a smaller page, never a larger one, so a single
request can't be used to pull an unbounded slice.
"""

from __future__ import annotations

from rest_framework.pagination import PageNumberPagination


class FindingPagination(PageNumberPagination):
    page_size = 50
    page_size_query_param = "page_size"
    max_page_size = 100


class VendorPagination(PageNumberPagination):
    # Same page/page_size semantics as FindingPagination (default 50, max 100);
    # a separate class keeps the vendor list's bounds independently tunable.
    page_size = 50
    page_size_query_param = "page_size"
    max_page_size = 100
