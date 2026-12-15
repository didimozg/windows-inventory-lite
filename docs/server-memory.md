# Server memory behavior

Server 2.0.2 retains Windows inventory, AD integration, agent deployment, licenses and management sessions. The Windows-only branch has no CAB download/cache, software installer job history, repository scanning or secondary client fleet.

Ingestion rejection logging prunes the in-memory list before disk I/O. Failed writes mark the log for a retained-snapshot rewrite when storage recovers; they do not disable count/age bounds. Debug logs have independent age and size limits. Completed agent deployment jobs persist their summaries and leave the in-memory job dictionary; credentials are omitted from summaries and released after work completes.

Distinguish process private memory, managed live heap and working set when diagnosing growth. Compare measurements at similar load and uptime. A sustained increase after full collections requires heap/root analysis; working-set growth alone does not prove a leak. Long-running production observation remains necessary after upgrades.

The self-tests exercise ingestion log retention during write failure and recovery, report replacement and concurrent report updates.
