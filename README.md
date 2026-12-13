# AWS security and cost checker

A daily check of one AWS account and region that emails a report of:

- SSH (22) or RDP (3389) open to the internet
- EBS volumes not attached to any server
- EBS volumes that are not encrypted

## How it works

```mermaid
flowchart LR
  A[EventBridge daily] --> B[Lambda Python]
  B --> C[EC2 security groups and EBS volumes]
  B --> D[SNS topic]
  D --> E[Email]
  B --> F[CloudWatch Logs]
```

## Deploy

1. `terraform init`
2. `terraform plan`
3. `terraform apply`
4. Confirm the subscription email from AWS.

Remove everything Terraform built with `terraform destroy`.

## Tested

An unused security group with SSH open was created and the checker reported it.

## Limits and next steps

It only reports and never changes resources. Next: automated tests, all regions and remote Terraform state.

## Screenshots

![Report email](screenshots/finding-email.png)

![Lambda function](screenshots/lambda.png)