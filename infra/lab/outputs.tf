output "env" {
  value = var.env
}

output "vpc_id" {
  description = "Pass this to infra/telemetry as -var lab_vpc_id=... to attach Flow Logs."
  value       = aws_vpc.lab.id
}

output "switched_on" {
  description = "Planted paths and decoys that are on in this build."
  value       = sort(tolist(setunion(var.planted, var.decoys)))
}

output "customer_bucket" {
  value = aws_s3_bucket.customer.id
}

output "public_bucket" {
  value = aws_s3_bucket.public.id
}

output "customers_table" {
  value = aws_dynamodb_table.customers.name
}

output "lab_principals" {
  description = "Users and roles in the lab (for the assumed-breach list)."
  value = {
    users = [
      aws_iam_user.dev_priya.name, aws_iam_user.ci_bot.name, aws_iam_user.contractor.name, aws_iam_user.support.name,
    ]
    roles = [
      aws_iam_role.web.name, aws_iam_role.orders_fn.name, aws_iam_role.url_fn.name, aws_iam_role.dev_fn.name,
      aws_iam_role.admin.name, aws_iam_role.intern.name, aws_iam_role.analyst.name, aws_iam_role.data.name,
      aws_iam_role.partner.name,
    ]
  }
}

output "web_server" {
  description = "The web server (public IP appears a minute after launch)."
  value = {
    instance_id = aws_instance.web.id
    public_ip   = aws_instance.web.public_ip
    vpc_id      = aws_vpc.lab.id
  }
}

output "backup_snapshot" {
  value = aws_ebs_snapshot.backup.id
}

output "api_url" {
  description = "The orders API. Try: <api_url>/orders?id=1"
  value       = aws_apigatewayv2_api.orders.api_endpoint
}

output "function_url" {
  description = "The url-fn function URL."
  value       = aws_lambda_function_url.url.function_url
}

output "web_public_ip" {
  value = aws_instance.web.public_ip
}

output "web_instance_id" {
  value = aws_instance.web.id
}
