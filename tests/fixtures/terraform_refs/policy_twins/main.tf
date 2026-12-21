# Reference resolution: provider-rendered twins.
#
# Every policy document here exists twice. The "_known" twin holds only values that are
# known while planning, so the provider renders it and the plan holds its JSON text.
# The "_deferred" twin is the same document with one input that is known only after
# apply (a bucket ARN, or another deferred document), so the plan holds no text and the
# document has to be recovered from its arguments. What is recovered must never
# contradict what the provider renders for the twin: its defaults, its merging of
# source and override documents, its handling of Id, Version and Sid.
# Source of plan.json; regenerate with scripts/regen_terraform_fixtures.sh.

terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.73.0"
    }
  }
}

# The plan is made offline with mock credentials; nothing here is ever applied.
provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

resource "aws_s3_bucket" "a" {
  bucket = "example-twins-a"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "r" {
  name               = "policy-twins"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

# -- Documents that the twins merge; all of them are known ----------------------------------

data "aws_iam_policy_document" "base" {
  policy_id = "base-id"

  statement {
    sid       = "Base"
    actions   = ["s3:ListAllMyBuckets"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "second" {
  policy_id = "second-id"

  statement {
    sid       = "Second"
    actions   = ["s3:GetBucketLocation"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "over" {
  policy_id = "over-id"

  statement {
    sid       = "Shared"
    effect    = "Deny"
    actions   = ["s3:DeleteObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/keep/*"]
  }

  statement {
    actions   = ["s3:GetObjectTagging"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "plain_over" {
  statement {
    sid       = "Extra"
    actions   = ["s3:GetObjectAcl"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "old_source" {
  version = "2008-10-17"

  statement {
    sid       = "Old"
    actions   = ["s3:GetObjectVersion"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

# -- merged: the Id of a source document, and its statements before the own ones ------------

data "aws_iam_policy_document" "merged_known" {
  source_policy_documents = [data.aws_iam_policy_document.base.json]

  statement {
    sid       = "Own"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "merged_deferred" {
  source_policy_documents = [data.aws_iam_policy_document.base.json]

  statement {
    sid       = "Own"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/*"]
  }
}

# -- two sources: the Id of the last source that has one ------------------------------------

data "aws_iam_policy_document" "sources_known" {
  source_policy_documents = [
    data.aws_iam_policy_document.base.json,
    data.aws_iam_policy_document.second.json,
  ]

  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "sources_deferred" {
  source_policy_documents = [
    data.aws_iam_policy_document.base.json,
    data.aws_iam_policy_document.second.json,
  ]

  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/*"]
  }
}

# -- old: an own version that a source document upgrades ------------------------------------

data "aws_iam_policy_document" "old_known" {
  version                 = "2008-10-17"
  source_policy_documents = [data.aws_iam_policy_document.base.json]

  statement {
    sid       = "Own"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "old_deferred" {
  version                 = "2008-10-17"
  source_policy_documents = [data.aws_iam_policy_document.base.json]

  statement {
    sid       = "Own"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/*"]
  }
}

# -- all_old: every document is of the old version ------------------------------------------

data "aws_iam_policy_document" "all_old_known" {
  version                 = "2008-10-17"
  source_policy_documents = [data.aws_iam_policy_document.old_source.json]

  statement {
    sid       = "Own"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "all_old_deferred" {
  version                 = "2008-10-17"
  source_policy_documents = [data.aws_iam_policy_document.old_source.json]

  statement {
    sid       = "Own"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/*"]
  }
}

# -- own_id: an own Id wins over the Id of a source -----------------------------------------

data "aws_iam_policy_document" "own_id_known" {
  policy_id               = "own-id"
  source_policy_documents = [data.aws_iam_policy_document.base.json]

  statement {
    sid       = "Own"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "own_id_deferred" {
  policy_id               = "own-id"
  source_policy_documents = [data.aws_iam_policy_document.base.json]

  statement {
    sid       = "Own"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/*"]
  }
}

# -- overridden: the Id of an override, a statement it replaces by Sid, one it appends ------

data "aws_iam_policy_document" "overridden_known" {
  policy_id                 = "own-id"
  override_policy_documents = [data.aws_iam_policy_document.over.json]

  statement {
    sid       = "Shared"
    actions   = ["s3:DeleteObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }

  statement {
    sid       = "Kept"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "overridden_deferred" {
  policy_id                 = "own-id"
  override_policy_documents = [data.aws_iam_policy_document.over.json]

  statement {
    sid       = "Shared"
    actions   = ["s3:DeleteObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }

  statement {
    sid       = "Kept"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/*"]
  }
}

# -- replaced: an own statement replaces the statement of a source with its Sid -------------

data "aws_iam_policy_document" "replaced_known" {
  source_policy_documents   = [data.aws_iam_policy_document.base.json]
  override_policy_documents = [data.aws_iam_policy_document.plain_over.json]

  statement {
    sid       = "Base"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "replaced_deferred" {
  source_policy_documents   = [data.aws_iam_policy_document.base.json]
  override_policy_documents = [data.aws_iam_policy_document.plain_over.json]

  statement {
    sid       = "Base"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/*"]
  }
}

# -- chained: a source that is itself a merged document -------------------------------------

data "aws_iam_policy_document" "chained_known" {
  source_policy_documents = [data.aws_iam_policy_document.merged_known.json]

  statement {
    sid       = "Outer"
    actions   = ["s3:PutObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

data "aws_iam_policy_document" "chained_deferred" {
  source_policy_documents = [data.aws_iam_policy_document.merged_deferred.json]

  statement {
    sid       = "Outer"
    actions   = ["s3:PutObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/*"]
  }
}

# -- bare: no statement at all ---------------------------------------------------------------

data "aws_iam_policy_document" "bare_known" {
  policy_id = "example-twins-fixed"
}

data "aws_iam_policy_document" "bare_deferred" {
  policy_id = aws_s3_bucket.a.id
}

# -- shapes: how the provider writes each kind of argument ----------------------------------

data "aws_iam_policy_document" "shapes_known" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/one"]
  }

  statement {
    sid         = "Many"
    effect      = "Deny"
    not_actions = ["s3:PutObject", "s3:AbortMultipartUpload", "s3:DeleteObject"]
    resources = [
      "arn:aws:s3:::example-twins-fixed/b",
      "arn:aws:s3:::example-twins-fixed/a/&{aws:username}",
      "arn:aws:s3:::example-twins-fixed/c",
    ]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:root", "arn:aws:iam::111122223333:root"]
    }

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = ["123456789012"]
    }

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["home/&{aws:username}/*", "shared/*"]
    }

    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::123456789012:role/app-*"]
    }
  }

  statement {
    sid           = "Everyone"
    actions       = ["s3:GetObject"]
    not_resources = ["arn:aws:s3:::example-twins-fixed/private/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }

  statement {
    sid       = "AnyAws"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::example-twins-fixed"]

    not_principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}

data "aws_iam_policy_document" "shapes_deferred" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/one"]
  }

  statement {
    sid         = "Many"
    effect      = "Deny"
    not_actions = ["s3:PutObject", "s3:AbortMultipartUpload", "s3:DeleteObject"]
    resources = [
      "arn:aws:s3:::example-twins-fixed/b",
      "arn:aws:s3:::example-twins-fixed/a/&{aws:username}",
      "arn:aws:s3:::example-twins-fixed/c",
    ]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:root", "arn:aws:iam::111122223333:root"]
    }

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = ["123456789012"]
    }

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["home/&{aws:username}/*", "shared/*"]
    }

    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::123456789012:role/app-*"]
    }
  }

  statement {
    sid           = "Everyone"
    actions       = ["s3:GetObject"]
    not_resources = ["arn:aws:s3:::example-twins-fixed/private/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }

  statement {
    sid       = "AnyAws"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::example-twins-fixed"]

    not_principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}

# -- ordered: two sources, named so that their order in the list is not alphabetical --------
#
# The Id is that of the last source and the statements stand in the order of the list.
# In the deferred twin both sources are deferred themselves, so the plan has to show
# which of them is which member of the list.

data "aws_iam_policy_document" "late_known" {
  policy_id = "late-id"

  statement {
    sid       = "Late"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/late/*"]
  }
}

data "aws_iam_policy_document" "early_known" {
  policy_id = "early-id"

  statement {
    sid       = "Early"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-twins-fixed/early/*"]
  }
}

data "aws_iam_policy_document" "late_deferred" {
  policy_id = "late-id"

  statement {
    sid       = "Late"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/late/*"]
  }
}

data "aws_iam_policy_document" "early_deferred" {
  policy_id = "early-id"

  statement {
    sid       = "Early"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/early/*"]
  }
}

data "aws_iam_policy_document" "ordered_known" {
  source_policy_documents = [
    data.aws_iam_policy_document.late_known.json,
    data.aws_iam_policy_document.early_known.json,
  ]
}

data "aws_iam_policy_document" "ordered_deferred" {
  source_policy_documents = [
    data.aws_iam_policy_document.late_deferred.json,
    data.aws_iam_policy_document.early_deferred.json,
  ]
}

# -- mixed: a deferred source before a known one ---------------------------------------------

data "aws_iam_policy_document" "mixed_known" {
  source_policy_documents = [
    data.aws_iam_policy_document.late_known.json,
    data.aws_iam_policy_document.base.json,
  ]
}

data "aws_iam_policy_document" "mixed_deferred" {
  source_policy_documents = [
    data.aws_iam_policy_document.late_deferred.json,
    data.aws_iam_policy_document.base.json,
  ]
}

# -- Every twin is assigned to a policy, so that the plan shows what the attribute holds ----

resource "aws_iam_role_policy" "merged_known" {
  name   = "merged-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.merged_known.json
}

resource "aws_iam_role_policy" "merged_deferred" {
  name   = "merged-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.merged_deferred.json
}

resource "aws_iam_role_policy" "sources_known" {
  name   = "sources-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.sources_known.json
}

resource "aws_iam_role_policy" "sources_deferred" {
  name   = "sources-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.sources_deferred.json
}

resource "aws_iam_role_policy" "old_known" {
  name   = "old-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.old_known.json
}

resource "aws_iam_role_policy" "old_deferred" {
  name   = "old-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.old_deferred.json
}

resource "aws_iam_role_policy" "all_old_known" {
  name   = "all-old-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.all_old_known.json
}

resource "aws_iam_role_policy" "all_old_deferred" {
  name   = "all-old-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.all_old_deferred.json
}

resource "aws_iam_role_policy" "own_id_known" {
  name   = "own-id-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.own_id_known.json
}

resource "aws_iam_role_policy" "own_id_deferred" {
  name   = "own-id-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.own_id_deferred.json
}

resource "aws_iam_role_policy" "overridden_known" {
  name   = "overridden-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.overridden_known.json
}

resource "aws_iam_role_policy" "overridden_deferred" {
  name   = "overridden-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.overridden_deferred.json
}

resource "aws_iam_role_policy" "replaced_known" {
  name   = "replaced-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.replaced_known.json
}

resource "aws_iam_role_policy" "replaced_deferred" {
  name   = "replaced-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.replaced_deferred.json
}

resource "aws_iam_role_policy" "chained_known" {
  name   = "chained-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.chained_known.json
}

resource "aws_iam_role_policy" "chained_deferred" {
  name   = "chained-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.chained_deferred.json
}

resource "aws_iam_role_policy" "bare_known" {
  name   = "bare-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.bare_known.json
}

resource "aws_iam_role_policy" "bare_deferred" {
  name   = "bare-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.bare_deferred.json
}

resource "aws_iam_role_policy" "shapes_known" {
  name   = "shapes-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.shapes_known.json
}

resource "aws_iam_role_policy" "shapes_deferred" {
  name   = "shapes-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.shapes_deferred.json
}

resource "aws_iam_role_policy" "ordered_known" {
  name   = "ordered-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.ordered_known.json
}

resource "aws_iam_role_policy" "ordered_deferred" {
  name   = "ordered-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.ordered_deferred.json
}

resource "aws_iam_role_policy" "mixed_known" {
  name   = "mixed-known"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.mixed_known.json
}

resource "aws_iam_role_policy" "mixed_deferred" {
  name   = "mixed-deferred"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.mixed_deferred.json
}
