// Libellés des services et de leurs états (tableau de bord, alertes) ; le nom technique reste affiché s'il n'a pas de traduction.
export function useServiceLabels() {
  const { t } = useT()
  const label = (prefix: string, k: string) => { const key = `${prefix}${k}`; const v = t(key); return v === key ? k : v }
  return {
    svcName: (n: string) => label('dash.svc.', n),
    stateText: (s: string) => label('dash.state.', s),
    /** Texte d'une alerte ; pour « service en défaut », le service et son état sont nommés comme sur le tableau de bord. */
    alertText: (a: any) => {
      const named = a.rule === 'node.service_down' ? { subject: label('dash.svc.', a.subject || ''), state: label('dash.state.', a.params?.state ?? '') } : {}
      return t(`alerts.rule.${a.rule}`, { node: a.node || '?', subject: a.subject || '', ...(a.params ?? {}), ...named })
    },
  }
}
