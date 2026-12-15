# Argonis avec Ansible

Le rôle `roles/argonis` installe Argonis depuis les releases GitHub (somme de contrôle
vérifiée), puis le configure comme **principal** ou **secondaire**.

Dans un cluster k3s :

- le principal tourne dans le cluster (chart Helm : `deploy/flux`, `deploy/terraform`) et
  inventorie les images exécutées par les pods ;
- chaque nœud reçoit ce rôle en **secondaire** et envoie l'inventaire de son système
  (paquets du nœud) au principal.

```
ansible-playbook -i inventaire.ini deploy/ansible/playbook.yml --ask-vault-pass
```

Épinglez `argonis_version` : une version précise rend le rôle idempotent et laisse
`argonis bump` (ou Renovate) proposer les mises à jour par demande de fusion. Avec
`latest`, une nouvelle version est installée à chaque passage du playbook.
