# Query the evidence with SQL instead of paging through LookupEvents by hand. Two Glue tables,
# partition-projected so no crawler is needed (crawlers are billed; projection is not): one over the
# CloudTrail logs, one over the VPC Flow Logs written to S3 by flowlogs.tf.
#
# Partition projection means Athena computes which S3 prefixes to scan from a formula instead of
# reading a partition catalogue, which also means a day with zero events costs nothing extra to scan.

resource "aws_s3_bucket" "athena_results" {
  bucket = "pt-athena-results-${local.account_id}"
}

resource "aws_s3_bucket_public_access_block" "athena_results" {
  bucket                  = aws_s3_bucket.athena_results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id
  rule {
    id     = "expire-query-results"
    status = "Enabled"
    filter {}
    expiration {
      days = 14
    }
  }
}

# A per-query scan limit keeps a mistaken "SELECT * FROM cloudtrail_logs" cheap: Athena is billed
# per byte scanned ($5 per TB), and at lab volume this ceiling is never reached by a correct query.
resource "aws_athena_workgroup" "pathtrace" {
  name = "pathtrace"

  configuration {
    enforce_workgroup_configuration    = true
    bytes_scanned_cutoff_per_query     = 536870912 # 512 MB
    publish_cloudwatch_metrics_enabled = true

    result_configuration {
      output_location = "s3://${aws_s3_bucket.athena_results.id}/results/"
      encryption_configuration {
        encryption_option = "SSE_S3"
      }
    }
  }
}

resource "aws_glue_catalog_database" "pathtrace" {
  name = "pathtrace"
}

# ---------------------------------------------------------------------------
# CloudTrail table. Columns match AWS's own published CloudTrail Athena schema, so the saved
# queries and the plan's example query (section 10.1) run unmodified.
# ---------------------------------------------------------------------------
resource "aws_glue_catalog_table" "cloudtrail" {
  name          = "cloudtrail_logs"
  database_name = aws_glue_catalog_database.pathtrace.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    EXTERNAL                        = "TRUE"
    "classification"                = "json"
    "projection.enabled"            = "true"
    "projection.region.type"        = "enum"
    "projection.region.values"      = join(",", distinct([var.region, "us-east-1"]))
    "projection.date.type"          = "date"
    "projection.date.range"         = "2026/01/01,NOW"
    "projection.date.format"        = "yyyy/MM/dd"
    "projection.date.interval"      = "1"
    "projection.date.interval.unit" = "DAYS"
    "storage.location.template"     = "s3://${aws_s3_bucket.evidence.id}/cloudtrail/AWSLogs/${local.account_id}/CloudTrail/$${region}/$${date}"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.evidence.id}/cloudtrail/AWSLogs/${local.account_id}/CloudTrail/"
    input_format  = "com.amazon.emr.cloudtrail.CloudTrailInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      serialization_library = "com.amazon.emr.hive.serde.CloudTrailSerde"
    }

    dynamic "columns" {
      for_each = {
        eventversion        = "string"
        useridentity        = "struct<type:string,principalid:string,arn:string,accountid:string,invokedby:string,accesskeyid:string,username:string,sessioncontext:struct<attributes:struct<mfaauthenticated:string,creationdate:string>,sessionissuer:struct<type:string,principalid:string,arn:string,accountid:string,username:string>>>"
        eventtime           = "string"
        eventsource         = "string"
        eventname           = "string"
        awsregion           = "string"
        sourceipaddress     = "string"
        useragent           = "string"
        errorcode           = "string"
        errormessage        = "string"
        requestparameters   = "string"
        responseelements    = "string"
        additionaleventdata = "string"
        requestid           = "string"
        eventid             = "string"
        resources           = "array<struct<arn:string,accountid:string,type:string>>"
        eventtype           = "string"
        apiversion          = "string"
        readonly            = "string"
        recipientaccountid  = "string"
        serviceeventdetails = "string"
        sharedeventid       = "string"
        vpcendpointid       = "string"
      }
      content {
        name = columns.key
        type = columns.value
      }
    }
  }

  partition_keys {
    name = "region"
    type = "string"
  }
  partition_keys {
    name = "date"
    type = "string"
  }
}

# ---------------------------------------------------------------------------
# VPC Flow Logs table (parquet, S3 destination from flowlogs.tf). Only useful once the lab's flow
# logs have been attached at least once, but the table costs nothing to have.
# ---------------------------------------------------------------------------
resource "aws_glue_catalog_table" "flow_logs" {
  name          = "flow_logs"
  database_name = aws_glue_catalog_database.pathtrace.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    EXTERNAL                       = "TRUE"
    "classification"               = "parquet"
    "projection.enabled"           = "true"
    "projection.aws_region.type"   = "enum"
    "projection.aws_region.values" = var.region
    "projection.year.type"         = "integer"
    "projection.year.range"        = "2026,2030"
    "projection.month.type"        = "integer"
    "projection.month.range"       = "1,12"
    "projection.month.digits"      = "2"
    "projection.day.type"          = "integer"
    "projection.day.range"         = "1,31"
    "projection.day.digits"        = "2"
    "projection.hour.type"         = "integer"
    "projection.hour.range"        = "0,23"
    "projection.hour.digits"       = "2"
    "storage.location.template"    = "s3://${aws_s3_bucket.evidence.id}/flowlogs/AWSLogs/${local.account_id}/vpcflowlogs/$${aws_region}/$${year}/$${month}/$${day}/$${hour}"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.evidence.id}/flowlogs/"
    input_format  = "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat"

    ser_de_info {
      serialization_library = "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe"
    }

    dynamic "columns" {
      for_each = {
        version      = "int"
        account_id   = "string"
        interface_id = "string"
        srcaddr      = "string"
        dstaddr      = "string"
        srcport      = "int"
        dstport      = "int"
        protocol     = "bigint"
        packets      = "bigint"
        bytes        = "bigint"
        start        = "bigint"
        end_time     = "bigint"
        action       = "string"
        log_status   = "string"
      }
      content {
        name = columns.key
        type = columns.value
      }
    }
  }

  partition_keys {
    name = "aws_region"
    type = "string"
  }
  partition_keys {
    name = "year"
    type = "string"
  }
  partition_keys {
    name = "month"
    type = "string"
  }
  partition_keys {
    name = "day"
    type = "string"
  }
  partition_keys {
    name = "hour"
    type = "string"
  }
}

# ---------------------------------------------------------------------------
# Saved queries. See them in the Athena console under "Saved queries", or run with the AWS CLI:
#   aws athena start-query-execution --query-execution-context Database=pathtrace \
#     --work-group pathtrace --query-string "$(aws athena get-named-query --named-query-id ID --query NamedQuery.QueryString --output text)"
# ---------------------------------------------------------------------------
resource "aws_athena_named_query" "who_changed_a_resource" {
  name      = "who-changed-a-resource"
  database  = aws_glue_catalog_database.pathtrace.name
  workgroup = aws_athena_workgroup.pathtrace.name
  query     = <<-SQL
    -- Replace the resource id (e.g. a security group id) and narrow the date/region partitions
    -- before running: an unfiltered scan reads every partition that exists.
    SELECT eventtime, eventname, useridentity.arn AS actor, sourceipaddress, useragent, eventid
    FROM cloudtrail_logs
    WHERE date = '2026/12/16' AND region = '${var.region}'
      AND eventsource = 'ec2.amazonaws.com'
      AND eventname IN ('AuthorizeSecurityGroupIngress', 'ModifySecurityGroupRules',
                         'RevokeSecurityGroupIngress', 'CreateSecurityGroup')
      AND json_extract_scalar(requestparameters, '$.groupId') = 'sg-REPLACE-ME'
    ORDER BY eventtime DESC
    LIMIT 20;
  SQL
}

resource "aws_athena_named_query" "what_did_this_principal_do" {
  name      = "what-did-this-principal-do"
  database  = aws_glue_catalog_database.pathtrace.name
  workgroup = aws_athena_workgroup.pathtrace.name
  query     = <<-SQL
    SELECT eventtime, eventsource, eventname, sourceipaddress, useragent, errorcode
    FROM cloudtrail_logs
    WHERE date = '2026/12/16' AND region = '${var.region}'
      AND useridentity.arn LIKE '%REPLACE-ME%'
    ORDER BY eventtime DESC
    LIMIT 50;
  SQL
}

resource "aws_athena_named_query" "data_events_on_sensitive_bucket" {
  name      = "data-events-on-sensitive-bucket"
  database  = aws_glue_catalog_database.pathtrace.name
  workgroup = aws_athena_workgroup.pathtrace.name
  query     = <<-SQL
    SELECT eventtime, eventname, useridentity.arn AS actor, sourceipaddress,
           json_extract_scalar(requestparameters, '$.bucketName') AS bucket,
           json_extract_scalar(requestparameters, '$.key') AS object_key
    FROM cloudtrail_logs
    WHERE date = '2026/12/16' AND region = '${var.region}'
      AND eventname IN ('GetObject', 'PutObject', 'DeleteObject')
    ORDER BY eventtime DESC
    LIMIT 50;
  SQL
}

resource "aws_athena_named_query" "connections_to_sg" {
  name      = "connections-seen-for-a-security-group-rule"
  database  = aws_glue_catalog_database.pathtrace.name
  workgroup = aws_athena_workgroup.pathtrace.name
  query     = <<-SQL
    -- Narrow the partitions before running. srcaddr/dstaddr let you check whether a "reaches" edge
    -- the graph computed from configuration was ever actually used.
    SELECT srcaddr, dstaddr, dstport, action, from_unixtime(start) AS started
    FROM flow_logs
    WHERE aws_region = '${var.region}' AND year = '2026' AND month = '12' AND day = '16'
    ORDER BY start DESC
    LIMIT 50;
  SQL
}
