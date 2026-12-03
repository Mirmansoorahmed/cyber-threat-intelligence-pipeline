"""Optional adapters to real systems: ServiceNow, Microsoft Sentinel, Splunk.

They are OFF by default. The pipeline never calls them on its own; a person runs
`cti push`. Without --live, `cti push` is a dry run: it writes the exact request
(token removed) or template to work/adapters/<name>/ and sends nothing.
With --live, the adapter reads its token from an environment variable and sends
the request. Rules are always created disabled; the SOC enables them.

These adapters are tested against mocked HTTP only (tests/test_adapters.py).
They have not been run against a real ServiceNow, Azure or Splunk tenant.
"""
