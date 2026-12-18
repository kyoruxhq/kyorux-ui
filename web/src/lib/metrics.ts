import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./api";

export type MetricsStatus = {
  collect: boolean; lastScrape: string | null; lastOk: string | null; series: number | null; error: string | null;
  plugin: { id: string; enabled: boolean; missing: string[]; perConsumer: boolean } | null;
};

const metricsUrl = (connectionId: string) => `/api/connections/${connectionId}/metrics`;
export const metricsStatusKey = (connectionId: string) => ["metrics-status", connectionId];

export function useMetricsStatus(connectionId: string, refetchInterval?: number) {
  return useQuery({
    queryKey: metricsStatusKey(connectionId),
    queryFn: () => api<MetricsStatus>(`${metricsUrl(connectionId)}/status`),
    ...(refetchInterval === undefined ? {} : { refetchInterval }),
  });
}

export function useSetMetricsCollection(connectionId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (collect: boolean) => api<Pick<MetricsStatus, "collect">>(metricsUrl(connectionId), { method: "PATCH", body: { collect } }),
    onSuccess: ({ collect }) => {
      const key = metricsStatusKey(connectionId);
      qc.setQueryData<MetricsStatus>(key, (status) => status && { ...status, collect });
      return qc.invalidateQueries({ queryKey: key });
    },
  });
}
