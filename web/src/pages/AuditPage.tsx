import { ScrollText } from "lucide-react";
import { useEffect, useState } from "react";
import { api, type AuditEntry } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { notify } from "@/lib/notify";
import { Empty, Loading, PageHeader, Panel, Table, Td, Tr } from "@/ui/common";

export function AuditPage() {
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  useEffect(() => {
    api.audit().then(setEntries, (e) => notify.error("Could not load the audit log", e));
  }, []);

  return (
    <>
      <PageHeader
        title="Audit log"
        description="The last 500 changes to keys and users. Entries are deleted after one year."
      />
      <Panel>
        {entries === null ? (
          <Loading />
        ) : entries.length === 0 ? (
          <Empty icon={<ScrollText size={28} />}>No entries yet.</Empty>
        ) : (
          <Table head={["Time", "Who", "Action", "Affected user", "Details"]}>
            {entries.map((e, i) => (
              <Tr key={i}>
                <Td className="whitespace-nowrap">{formatDateTime(e.at)}</Td>
                <Td className="whitespace-nowrap">{e.actor === "keycloak-sync" ? "Keycloak sync" : e.actor}</Td>
                <Td className="font-medium whitespace-nowrap text-neutral-900 dark:text-neutral-100">{e.action}</Td>
                <Td className="whitespace-nowrap">{e.targetUser}</Td>
                <Td className="text-neutral-500 dark:text-neutral-400">
                  {e.detail}
                  {e.keyId && <span className="ml-1 font-mono text-xs opacity-60">[{e.keyId}]</span>}
                </Td>
              </Tr>
            ))}
          </Table>
        )}
      </Panel>
    </>
  );
}
