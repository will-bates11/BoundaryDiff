# EKS add-ons of a stack that does not exist yet. The plan beside this
# directory was made from it, without an account.
terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

locals {
  trust = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:TagSession"]
      Principal = { Service = "pods.eks.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role" "csi" {
  name               = "csi"
  assume_role_policy = local.trust
}

resource "aws_iam_role" "cni" {
  name               = "cni"
  assume_role_policy = local.trust
}

resource "aws_eks_addon" "pods" {
  cluster_name = "shop"
  addon_name   = "aws-ebs-csi-driver"
  pod_identity_association {
    service_account = "ebs-csi-controller-sa"
    role_arn        = aws_iam_role.csi.arn
  }
}

resource "aws_eks_addon" "two" {
  cluster_name = "shop"
  addon_name   = "adot"
  pod_identity_association {
    service_account = "zeta"
    role_arn        = aws_iam_role.csi.arn
  }
  pod_identity_association {
    service_account = "alpha"
    role_arn        = aws_iam_role.cni.arn
  }
  pod_identity_association {
    service_account = "beta"
    role_arn        = "arn:aws:iam::123456789012:role/shared"
  }
}

resource "aws_eks_addon" "oidc" {
  cluster_name             = "shop"
  addon_name               = "vpc-cni"
  service_account_role_arn = aws_iam_role.cni.arn
}

resource "aws_eks_addon" "dynamic" {
  cluster_name = "shop"
  addon_name   = "agent"
  dynamic "pod_identity_association" {
    for_each = { a = aws_iam_role.csi.arn }
    content {
      service_account = pod_identity_association.key
      role_arn        = pod_identity_association.value
    }
  }
}

resource "aws_eks_addon" "none" {
  cluster_name = "shop"
  addon_name   = "kube-proxy"
}
