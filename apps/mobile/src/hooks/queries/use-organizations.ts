import { unwrap, type OrganizationSummaryDto } from "@safe/sdk";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, queryKeys, useAuth } from "@/lib/api";

export function useOrganizations() {
  const queryClient = useQueryClient();
  const { isAuthenticated, createOrganization, switchOrganization } = useAuth();
  const [newOrgName, setNewOrgName] = useState("");

  const listQuery = useQuery<OrganizationSummaryDto[]>({
    queryKey: queryKeys.auth.organizations(),
    queryFn: () => unwrap(api.listOrganizations()),
    enabled: isAuthenticated,
    staleTime: 1000 * 60 * 5,
  });

  const createMutation = useMutation({
    mutationFn: (name: string) => createOrganization(name),
    onSuccess: () => {
      setNewOrgName("");
      void queryClient.invalidateQueries({
        queryKey: queryKeys.auth.organizations(),
      });
    },
  });

  const switchMutation = useMutation({
    mutationFn: (orgId: string) => switchOrganization(orgId),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: queryKeys.auth.organizations(),
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.entitlements.all,
      });
    },
  });

  return {
    organizations: listQuery.data ?? [],
    isLoading: listQuery.isLoading,
    newOrgName,
    setNewOrgName,
    createOrg: () => {
      if (newOrgName.trim().length >= 2) {
        createMutation.mutate(newOrgName.trim());
      }
    },
    switchOrg: (orgId: string) => switchMutation.mutate(orgId),
    isMutating: createMutation.isPending || switchMutation.isPending,
  };
}
