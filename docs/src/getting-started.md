# Getting started

## Prepare the device

Set an iPhone or iPad passcode before using Krotri Auth. Source installation requires a Mac, Xcode and appropriate Apple signing and capabilities. A simulator is useful for development, but does not establish that APNs, App Attest or Secure Enclave signing work on a phone.

## Pair and verify

Add a device on your Krotri Account devices page, then scan its QR code, paste its link, or enter the user ID and PIN. A typed code goes to Krotri Account; turn on **Use my own server** and enter its HTTPS address if your organization runs its own. Check that the server is the intended one and allow notifications for push approvals. Keep another sign-in or recovery method until a real sign-in has succeeded.

TOTP secrets have no backup, export or sync. Save the recovery codes issued by every service before relying on this device.
