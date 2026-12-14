# Spending guard.
#
# A budget is an ALERT, not a cap: AWS only emails you, and its data lags by hours.
# The real protection is tearing the lab down after every session. The budget
# action below adds one more safety net: at the highest limit it attaches a deny
# policy to pt-deployer and pt-apply, so nothing new that costs money can be created.

locals {
  top_limit = max(var.budget_limits_usd...)
}

resource "aws_budgets_budget" "monthly" {
  for_each = { for l in var.budget_limits_usd : tostring(l) => l }

  name         = "pt-monthly-${each.key}-usd"
  budget_type  = "COST"
  limit_amount = tostring(each.value)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  # Credits are left OUT of the amount on purpose. With credits counted, a Free-plan
  # account always shows $0 spent and the alert would never fire.
  cost_types {
    include_credit             = false
    include_discount           = true
    include_other_subscription = true
    include_recurring          = true
    include_refund             = false
    include_subscription       = true
    include_support            = true
    include_tax                = true
    include_upfront            = true
    use_amortized              = false
    use_blended                = false
  }

  dynamic "notification" {
    for_each = [80, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = var.alert_emails
    }
  }
}

# ---------------------------------------------------------------------------
# Spend-stop: deny creating anything that bills by the hour.
# It never blocks deletes, so terraform destroy still works.
# ---------------------------------------------------------------------------
resource "aws_iam_policy" "spend_stop" {
  name        = "pt-spend-stop"
  description = "Attached automatically by the budget action. Blocks creating new billable resources."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "PathTraceSpendStop"
      Effect = "Deny"
      Action = [
        "ec2:RunInstances", "ec2:StartInstances", "ec2:CreateNatGateway", "ec2:AllocateAddress",
        "rds:CreateDBInstance", "rds:StartDBInstance", "lambda:CreateFunction",
        "kms:CreateKey", "secretsmanager:CreateSecret", "config:PutConfigurationRecorder",
        "config:StartConfigurationRecorder", "wafv2:CreateWebACL", "cloudtrail:CreateTrail",
        "elasticloadbalancing:CreateLoadBalancer", "eks:CreateCluster",
      ]
      Resource = "*"
    }]
  })
}

# The role AWS Budgets uses to attach that policy.
resource "aws_iam_role" "budget_action" {
  count = var.enable_budget_action ? 1 : 0

  name        = "pt-budget-action"
  description = "Assumed by AWS Budgets to attach pt-spend-stop to pt-deployer and pt-apply."

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "budgets.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "budget_action" {
  count = var.enable_budget_action ? 1 : 0

  name = "attach-spend-stop"
  role = aws_iam_role.budget_action[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
      Resource = [aws_iam_role.deployer.arn, aws_iam_role.apply.arn]
      Condition = {
        ArnEquals = { "iam:PolicyARN" = aws_iam_policy.spend_stop.arn }
      }
    }]
  })
}

resource "aws_budgets_budget_action" "spend_stop" {
  count = var.enable_budget_action ? 1 : 0

  budget_name        = aws_budgets_budget.monthly[tostring(local.top_limit)].name
  action_type        = "APPLY_IAM_POLICY"
  approval_model     = "AUTOMATIC"
  notification_type  = "ACTUAL"
  execution_role_arn = aws_iam_role.budget_action[0].arn

  action_threshold {
    action_threshold_type  = "PERCENTAGE"
    action_threshold_value = 100
  }

  definition {
    iam_action_definition {
      policy_arn = aws_iam_policy.spend_stop.arn
      roles      = [aws_iam_role.deployer.name, aws_iam_role.apply.name]
    }
  }

  subscriber {
    subscription_type = "EMAIL"
    address           = var.alert_emails[0]
  }
}

# ---------------------------------------------------------------------------
# Optional: Cost Anomaly Detection (spots unusual spend sooner than a budget).
# ---------------------------------------------------------------------------
resource "aws_ce_anomaly_monitor" "services" {
  count = var.enable_anomaly_detection ? 1 : 0

  name              = "pt-service-monitor"
  monitor_type      = "DIMENSIONAL"
  monitor_dimension = "SERVICE"
}

resource "aws_ce_anomaly_subscription" "daily" {
  count = var.enable_anomaly_detection ? 1 : 0

  name             = "pt-daily-anomalies"
  frequency        = "DAILY"
  monitor_arn_list = [aws_ce_anomaly_monitor.services[0].arn]

  subscriber {
    type    = "EMAIL"
    address = var.alert_emails[0]
  }

  threshold_expression {
    dimension {
      key           = "ANOMALY_TOTAL_IMPACT_ABSOLUTE"
      match_options = ["GREATER_THAN_OR_EQUAL"]
      values        = ["1"]
    }
  }
}
