# Host Cloud DLP on AWS

Use **one Ubuntu EC2 instance, Docker Compose and cron**. The dashboard and scheduled scanner share the same Docker volume on the same host. The volume contains SQLite, policies, findings and local quarantine. The scanner uses a nonblocking lock to prevent overlapping runs. EC2, EBS, public IPv4 and S3 usage may incur charges.

## 1. Launch EC2 and copy the project

Launch an Ubuntu 24.04 EC2 instance with encrypted EBS storage and a public IPv4 address for SSH. In its security group, allow inbound TCP 22 from your public IP only. Keep port 8000 private. Install Docker Engine and the Compose plugin on the instance using the [Docker Ubuntu guide](https://docs.docker.com/engine/install/ubuntu/).

From the parent directory on your Mac, copy the source without local findings or dependencies. Replace the key and host first.

```bash
tar --exclude='cloud-dlp/data' --exclude='node_modules' --exclude='.env*' --exclude='.venv' --exclude='__pycache__' --exclude='.ruff_cache' -czf - cloud-dlp |
  ssh -i ~/path/to/key.pem ubuntu@EC2_PUBLIC_IP 'tar -xzf -'
```

## 2. Start the dashboard

SSH into EC2 and run the following. The generated password persists in the project's private environment file. Keep it in your password manager. The dashboard username is `operator`.

```bash
cd ~/cloud-dlp
umask 077
if [ ! -f .env ]; then
  printf 'DLP_PASSWORD=%s\n' "$(openssl rand -hex 24)" > .env
fi
sudo docker compose up -d --build
sudo docker compose logs --tail=40 dashboard
```

From your Mac, create an encrypted tunnel and keep that terminal open.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 8000:127.0.0.1:8000 \
  -i ~/path/to/key.pem ubuntu@EC2_PUBLIC_IP
```

Open [the dashboard](http://127.0.0.1:8000). If your Mac already uses port 8000, substitute `8001:127.0.0.1:8000` and browse to port 8001.

## 3. Run and schedule the scanner on EC2

Test once on the server. `--dry-run` inspects files without moving them. In local mode, upload a synthetic sample in the dashboard first.

```bash
cd ~/cloud-dlp
sudo docker compose exec -T dashboard python -m backend.app scan --dry-run
```

Use `sudo crontab -e` on EC2. Add the following to scan hourly at minute 17. Update the absolute path if you copied the project elsewhere.

```cron
17 * * * * cd /home/ubuntu/cloud-dlp && /usr/bin/docker compose exec -T dashboard python -m backend.app scan --dry-run >> /var/log/cloud-dlp-scan.log 2>&1
```

Check the dashboard's run history and `sudo tail /var/log/cloud-dlp-scan.log` after the first scheduled run. Keep `--dry-run` during evaluation. Remove it when you want persisted findings and the configured remediation behavior. In S3 report-only mode, this records findings without modifying objects. In the default local mode, flagged files move to local quarantine. Configure log rotation if the cron job will run continuously.

Enable the container restart policy on EC2 if it should resume after reboot.

```bash
sudo docker update --restart unless-stopped "$(sudo docker compose ps -q dashboard)"
```

Reapply the policy if Compose recreates the container. Preserve the Docker volume across updates and back it up with the service and cron writes stopped.

## 4. Connect S3 when ready

Start with a private test bucket and a dedicated prefix. Attach an EC2 instance role scoped to `s3:ListBucket` for the prefix and `s3:GetObject` for objects under it. If you require IMDSv2, set the metadata response hop limit to 2 for the bridge-networked container. Set your region and source in the service's `environment` block in `compose.yaml`.

```yaml
AWS_DEFAULT_REGION: ap-south-1
DLP_S3_BUCKET: replace-with-test-bucket
DLP_S3_PREFIX: incoming/
```

Recreate the service with `sudo docker compose up -d`, then dry-run it again. Upload S3 test inputs directly to the bucket. Leave `DLP_QUARANTINE_BUCKET` unset for report-only operation. The existing deployment notes cover opt-in S3 containment, OIDC and audit checkpoints. Run the cloud acceptance checks there before enabling deletion. [Deployment handoff](deploy/README.md)

## When to use EventBridge Scheduler

Use EventBridge Scheduler when you move scanner runs to ECS and need AWS to launch them independently of the dashboard host. This repository includes [a scheduler template](deploy/scheduler.yaml). It expects an existing ECS cluster, Fargate task definition, task and execution roles, and networking. The task and dashboard need a deliberate shared-state design before migration. An ephemeral Fargate task cannot update the EC2 dashboard's local SQLite volume.

Use either cron or EventBridge for the same scan scope. For the current single-instance project, cron is the direct path.

## References

- [EC2 security groups](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/creating-security-group.html)
- [S3 security and IAM roles](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)
- [S3 conditional deletes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html)
