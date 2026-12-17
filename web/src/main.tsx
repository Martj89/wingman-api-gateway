import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import { api, type Me, setCsrf } from "@/lib/api";
import { navigate, usePath } from "@/lib/router";
import { AdminPage } from "@/pages/AdminPage";
import { AuditPage } from "@/pages/AuditPage";
import { ErrorPage } from "@/pages/ErrorPage";
import { KeysPage } from "@/pages/KeysPage";
import { Shell } from "@/Shell";
import { AppToaster, Loading } from "@/ui/common";
import { ConfirmHost } from "@/ui/ConfirmHost";

function App() {
  const path = usePath();
  const [me, setMe] = useState<Me | null>(null);

  useEffect(() => {
    if (path === "/error") return;
    api.me().then((m) => {
      setCsrf(m.csrf);
      setMe(m);
    }, () => {});
  }, [path === "/error"]); // eslint-disable-line react-hooks/exhaustive-deps

  if (path === "/error") return <ErrorPage />;
  if (!me) return <Loading />;

  const adminPage = path === "/admin" || path === "/audit";
  if (adminPage && !me.isAdmin) {
    navigate("/");
    return null;
  }

  return (
    <Shell me={me}>
      {path === "/admin" ? <AdminPage me={me} /> : path === "/audit" ? <AuditPage /> : <KeysPage me={me} />}
    </Shell>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
    <ConfirmHost />
    <AppToaster />
  </StrictMode>,
);
