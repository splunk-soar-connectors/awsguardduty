# This source file is awsguardduty_connector.py.
#
# Copyright (c) 2019-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
#
#
# Phantom App imports
import ast
import json
import sys
from datetime import datetime, timedelta, timezone

import phantom.app as phantom
import requests
from boto3 import Session, client
from botocore.config import Config
from bs4 import UnicodeDammit
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

import awsguardduty_consts as consts
from awsguardduty_security import (
    record_pagination_token,
    severity_criterion,
    severity_label,
    unresolved_finding_ids,
    utc_milliseconds,
)


class RetVal(tuple):
    def __new__(cls, val1, val2=None):
        return tuple.__new__(RetVal, (val1, val2))


class AwsGuarddutyConnector(BaseConnector):
    def __init__(self):
        # Call the BaseConnectors init first
        super().__init__()

        self._state = None
        self._region = None
        self._access_key = None
        self._secret_key = None
        self._session_token = None
        self._base_url = None
        self._proxy = None

    @staticmethod
    def _sanitize_action_parameters(param):
        return {key: value for key, value in param.items() if key != "credentials"}

    def _handle_py_ver_compat_for_input_str(self, input_str, always_encode=False):
        """
        This method returns the encoded|original string based on the Python version.
        :param input_str: Input string to be processed
        :param always_encode: Used if the string needs to be encoded for python 3
        :return: input_str (Processed input string based on following logic 'input_str - Python 3; encoded input_str - Python 2')
        """

        try:
            if input_str is not None and (self._python_version == 2 or always_encode):
                input_str = UnicodeDammit(input_str).unicode_markup.encode("utf-8")
        except BaseException:
            self.debug_print(consts.AWSGUARDDUTY_PY_2TO3_ERR_MSG)

        return input_str

    def _get_error_message_from_exception(self, e):
        """This method is used to get appropriate error message from the exception.
        :param e: Exception object
        :return: error message
        """
        error_code = consts.AWSGUARDDUTY_ERR_CODE_UNAVAILABLE
        error_msg = consts.AWSGUARDDUTY_ERR_MSG_UNAVAILABLE

        try:
            if e.args:
                if len(e.args) > 1:
                    error_code = e.args[0]
                    error_msg = e.args[1]
                elif len(e.args) == 1:
                    error_code = consts.AWSGUARDDUTY_ERR_CODE_UNAVAILABLE
                    error_msg = e.args[0]
        except BaseException:
            pass

        try:
            error_msg = self._handle_py_ver_compat_for_input_str(error_msg)
        except TypeError:
            error_msg = consts.AWSGUARDDUTY_UNICODE_DAMMIT_TYPE_ERR_MSG
        except BaseException:
            error_msg = consts.AWSGUARDDUTY_ERR_MSG_UNAVAILABLE

        return f"Error Code: {error_code}. Error Message: {error_msg}"

    def _validate_integer(self, action_result, parameter, key, allow_zero=False):
        """This method is to check if the provided input parameter value
        is a non-zero positive integer and returns the integer value of the parameter itself.

        :param action_result: Action result or BaseConnector object
        :param parameter: input parameter
        :param key: input parameter message key
        :allow_zero: whether zero should be considered as valid value or not
        :return: integer value of the parameter or None in case of failure
        """

        if parameter is not None:
            try:
                if not float(parameter).is_integer():
                    return action_result.set_status(
                        phantom.APP_ERROR, consts.AWSGUARDDUTY_VALID_INT_MSG.format(param=key)
                    ), None

                parameter = int(parameter)
            except BaseException:
                return action_result.set_status(
                    phantom.APP_ERROR, consts.AWSGUARDDUTY_VALID_INT_MSG.format(param=key)
                ), None

            if parameter < 0:
                return action_result.set_status(
                    phantom.APP_ERROR, consts.AWSGUARDDUTY_NON_NEG_INT_MSG.format(param=key)
                ), None
            if not allow_zero and parameter == 0:
                return action_result.set_status(
                    phantom.APP_ERROR,
                    consts.AWSGUARDDUTY_NON_NEG_NON_ZERO_INT_MSG.format(param=key),
                ), None

        return phantom.APP_SUCCESS, parameter

    def _create_client(self, action_result, param=None):
        boto_config = None
        if self._proxy:
            boto_config = Config(proxies=self._proxy)

        access_key = self._access_key
        secret_key = self._secret_key
        session_token = self._session_token

        # Use action-scoped credentials only for this client. Never copy them onto
        # the connector because a later action must return to the asset identity.
        if param and "credentials" in param:
            try:
                temp_credentials = ast.literal_eval(param["credentials"])
            except Exception as e:
                return action_result.set_status(
                    phantom.APP_ERROR, f"Failed to get temporary credentials: {e}"
                )

            if not isinstance(temp_credentials, dict):
                return action_result.set_status(
                    phantom.APP_ERROR, "Temporary credentials must be a dictionary"
                )

            access_key = temp_credentials.get("AccessKeyId")
            secret_key = temp_credentials.get("SecretAccessKey")
            session_token = temp_credentials.get("SessionToken")
            if not isinstance(access_key, str) or not access_key.strip():
                return action_result.set_status(
                    phantom.APP_ERROR, "Temporary credentials are missing AccessKeyId"
                )
            if not isinstance(secret_key, str) or not secret_key.strip():
                return action_result.set_status(
                    phantom.APP_ERROR, "Temporary credentials are missing SecretAccessKey"
                )
            if session_token is not None and not isinstance(session_token, str):
                return action_result.set_status(
                    phantom.APP_ERROR, "Temporary SessionToken must be a string"
                )

            self.save_progress("Using temporary assume role credentials for action")

        try:
            if access_key and secret_key:
                self.debug_print("Creating boto3 client with API keys")
                self._client = client(
                    "guardduty",
                    region_name=self._region,
                    aws_access_key_id=access_key,
                    aws_secret_access_key=secret_key,
                    aws_session_token=session_token,
                    config=boto_config,
                )
            else:
                self.debug_print("Creating boto3 client without API keys")
                self._client = client("guardduty", region_name=self._region, config=boto_config)

        except Exception as e:
            error_message = self._get_error_message_from_exception(e)
            return action_result.set_status(
                phantom.APP_ERROR, f"{consts.AWSGUARDDUTY_CREATE_CLIENT_ERR_MSG}. {error_message}"
            )

        return phantom.APP_SUCCESS

    def _sanitize_dates(self, cur_obj):
        try:
            json.dumps(cur_obj)
            return cur_obj
        except BaseException:
            pass

        if isinstance(cur_obj, dict):
            new_dict = {}
            for k, v in cur_obj.items():
                new_dict[k] = self._sanitize_dates(v)
            return new_dict

        if isinstance(cur_obj, list):
            new_list = []
            for v in cur_obj:
                new_list.append(self._sanitize_dates(v))
            return new_list

        if isinstance(cur_obj, datetime):
            return cur_obj.strftime("%Y-%m-%d %H:%M:%S")

        return cur_obj

    def _handle_test_connectivity(self, param):
        """This function is used to handle the test connectivity action.

        :param param: Dictionary of input parameters
        :return: Status(phantom.APP_SUCCESS/phantom.APP_ERROR)
        """

        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        self.save_progress("Connecting to endpoint")

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        ret_val, _ = self._make_boto_call(action_result, "list_invitations", MaxResults=1)

        if phantom.is_fail(ret_val):
            self.save_progress(consts.AWSGUARDDUTY_TEST_CONN_FAILED_MSG)
            return action_result.get_status()

        self.save_progress(consts.AWSGUARDDUTY_TEST_CONN_PASSED_MSG)
        return action_result.set_status(phantom.APP_SUCCESS)

    def _create_container(self, finding):
        """This function is used to create the container in Phantom using finding data.

        :param finding: Data of single finding
        :return: container_id
        """

        container_dict = {}
        container_dict["name"] = finding["Title"]
        container_dict["source_data_identifier"] = finding["Id"]
        container_dict["description"] = finding["Description"]

        container_creation_status, container_creation_msg, container_id = self.save_container(
            container=container_dict
        )

        if phantom.is_fail(container_creation_status):
            self.debug_print(container_creation_msg)
            self.save_progress(
                "{}. {error_message}".format(
                    consts.AWSGUARDDUTY_CREATE_CONTAINER_ERR_MSG.format(finding_id=finding["Id"]),
                    error_message=container_creation_msg,
                )
            )
            return None

        return container_id

    def _create_artifacts(self, finding, container_id):
        """This function is used to create artifacts in given container using finding data.

        :param finding: Data of single finding
        :param container_id: ID of container in which we have to create the artifacts
        :return: status(success/failure), message
        """

        artifact = {}
        artifact["name"] = "Finding Artifact"
        artifact["container_id"] = container_id
        artifact["source_data_identifier"] = finding["Id"]
        artifact["cef"] = finding

        create_artifact_status, create_artifact_msg, _ = self.save_artifacts([artifact])

        if phantom.is_fail(create_artifact_status):
            return phantom.APP_ERROR, create_artifact_msg

        return phantom.APP_SUCCESS, consts.AWSGUARDDUTY_CREATE_ARTIFACT_MSG

    def _handle_on_poll(self, param):
        """This function is used to handle on_poll.

        :param param: Dictionary of input parameters
        :return: status success/failure
        """

        self.debug_print(f"In action handler for: {self.get_action_identifier()}")
        self.save_progress(f"In action handler for: {self.get_action_identifier()}")
        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        filter_name = self._filter_name

        container_count = int(param.get(phantom.APP_JSON_CONTAINER_COUNT))

        poll_now = self.is_poll_now()
        end_time = datetime.now(timezone.utc)

        # Fetch the start_time of polling for the first run
        initial_time = int((end_time - timedelta(self._days)).timestamp() * 1000)
        first_run = self._state.get("first_run", True)
        filter_changed = (
            filter_name or self._state.get("filter_name")
        ) and filter_name != self._state.get("filter_name")
        reset_checkpoint = first_run or filter_changed
        checkpoint_time = initial_time
        checkpoint_ids = set()

        if not poll_now:
            if self._state.get("checkpoint_version") != consts.AWSGUARDDUTY_CHECKPOINT_VERSION:
                try:
                    legacy_checkpoint = int(self._state.get("last_updated_time", initial_time))
                except (TypeError, ValueError):
                    legacy_checkpoint = initial_time
                checkpoint_time = min(legacy_checkpoint, initial_time)
                self._state["last_updated_time"] = checkpoint_time
                self._state["last_updated_ids"] = []
                self._state["checkpoint_version"] = consts.AWSGUARDDUTY_CHECKPOINT_VERSION
            elif not reset_checkpoint:
                try:
                    checkpoint_time = int(self._state.get("last_updated_time", initial_time))
                except (TypeError, ValueError):
                    checkpoint_time = initial_time
                checkpoint_ids = {
                    finding_id
                    for finding_id in self._state.get("last_updated_ids", [])
                    if isinstance(finding_id, str) and finding_id
                }
            if reset_checkpoint:
                checkpoint_time = initial_time
                checkpoint_ids = set()
                self._state["last_updated_time"] = checkpoint_time
                self._state["last_updated_ids"] = []
                self._state["checkpoint_version"] = consts.AWSGUARDDUTY_CHECKPOINT_VERSION

        if reset_checkpoint or poll_now:
            criteria_dict = {
                "updatedAt": {
                    "Gt": max(0, initial_time - consts.AWSGUARDDUTY_CHECKPOINT_OVERLAP_MS)
                }
            }
            if not poll_now and first_run:
                self._state["first_run"] = False

            # Store the 'filter_name' in state file to determine if the value of this parameter gets changed at an interim state
            if filter_name:
                self._state["filter_name"] = filter_name
            elif not filter_name and self._state.get("filter_name"):
                self._state.pop("filter_name")
        else:
            # GuardDuty evaluates this boundary at one-second accuracy. Query an
            # overlap and suppress only findings proven durable at the checkpoint.
            criteria_dict = {
                "updatedAt": {
                    "Gt": max(0, checkpoint_time - consts.AWSGUARDDUTY_CHECKPOINT_OVERLAP_MS)
                }
            }

        if not self._state.get("detector_id"):
            # Getting the detectors ID
            list_detectors = self._paginator("list_detectors", None, action_result)

            if not list_detectors:
                self.save_progress("No detectors found for AWS GuardDuty")
                return action_result.get_status()

            detector_id = list_detectors[0]

            self._state["detector_id"] = detector_id
        else:
            detector_id = self._state.get("detector_id")

        # Fetching the filter details
        finding_criteria = dict()
        if filter_name:
            ret_val, response = self._make_boto_call(
                action_result, "get_filter", DetectorId=detector_id, FilterName=filter_name
            )

            if phantom.is_fail(ret_val):
                return action_result.get_status()

            finding_criteria = response.get("FindingCriteria", {})

        # Removing the existing filter criteria of updatedAt and explicitly using the start_time calculated
        # above for the On Poll logic
        try:
            finding_criteria["Criterion"].pop("updatedAt")
        except KeyError:
            pass
        # Creating the sorting criteria according to the polling method(poll now / scheduling)
        sort_criteria = {"AttributeName": "updatedAt", "OrderBy": "ASC"}
        if poll_now:
            sort_criteria = {"AttributeName": "updatedAt", "OrderBy": "DESC"}

        kwargs = {"DetectorId": detector_id, "SortCriteria": sort_criteria}

        # Updates the Criterion by adding criteria_dict
        if finding_criteria:
            finding_criteria["Criterion"].update(criteria_dict)
        else:
            finding_criteria["Criterion"] = criteria_dict

        kwargs["FindingCriteria"] = finding_criteria

        list_findings = self._paginator("list_findings", None, action_result, **kwargs)

        if list_findings is None:
            self.save_progress("No findings found")
            return action_result.get_status()

        self.save_progress("Ingesting data")

        all_findings = list()

        # Fetches the details of finding in a bunch of 50 findings
        while list_findings:
            ret_val, res = self._make_boto_call(
                action_result,
                "get_findings",
                DetectorId=detector_id,
                FindingIds=list_findings[: min(50, len(list_findings))],
                SortCriteria=sort_criteria,
            )

            if phantom.is_fail(ret_val):
                return action_result.get_status()

            try:
                del res["ResponseMetadata"]
            except BaseException:
                pass

            findings_data = res.get("Findings")

            if not findings_data:
                self.save_progress("No findings found")
                return action_result.get_status()

            for finding in findings_data:
                if finding.get("Severity") is not None:
                    numeric_severity = finding["Severity"]
                    finding["SeverityValue"] = numeric_severity
                    finding["Severity"] = severity_label(numeric_severity) or numeric_severity

                    # Parse S3 bucket details
                    try:
                        s3BucketDetails_list = finding["Resource"]["S3BucketDetails"]
                        if s3BucketDetails_list:
                            s3BucketDetails_dict = {}
                            for element in s3BucketDetails_list:
                                s3BucketDetails_dict[element["Arn"]] = element
                            finding["Resource"]["S3BucketDetails"] = s3BucketDetails_dict
                    except BaseException:
                        continue

            all_findings.extend(findings_data)

            del list_findings[: min(50, len(list_findings))]

        if not all_findings:
            self.save_progress("No new findings found to poll")
            return action_result.set_status(phantom.APP_SUCCESS)

        if not poll_now:
            pending_findings = []
            malformed_findings = []
            for finding in all_findings:
                try:
                    updated_at_ms = utc_milliseconds(finding.get("UpdatedAt"))
                except (TypeError, ValueError):
                    malformed_findings.append(finding)
                    continue
                finding_id = finding.get("Id")
                if updated_at_ms < checkpoint_time or (
                    updated_at_ms == checkpoint_time and finding_id in checkpoint_ids
                ):
                    continue
                pending_findings.append((updated_at_ms, str(finding_id or ""), finding))
            pending_findings.sort(key=lambda item: (item[0], item[1]))
            all_findings = malformed_findings + [item[2] for item in pending_findings]

        last_successful_updated_at = None
        next_checkpoint_time = checkpoint_time
        next_checkpoint_ids = set(checkpoint_ids)
        checkpoint_blocked = False
        save_failures = 0
        ingested_count = 0
        for finding in all_findings[:container_count]:
            try:
                finding_updated_at = utc_milliseconds(finding.get("UpdatedAt"))
            except (TypeError, ValueError):
                self.debug_print(f"Finding {finding.get('Id')} has an invalid UpdatedAt value")
                save_failures += 1
                checkpoint_blocked = True
                continue

            try:
                container_id = self._create_container(finding)
            except Exception as exc:
                self.debug_print(
                    f"Failed to create container for finding {finding.get('Id')}: {exc}"
                )
                container_id = None

            if not container_id:
                save_failures += 1
                checkpoint_blocked = True
                continue

            artifacts_creation_status, artifacts_creation_msg = self._create_artifacts(
                finding=finding, container_id=container_id
            )

            if phantom.is_fail(artifacts_creation_status):
                self.debug_print(
                    f"{consts.AWSGUARDDUTY_CREATE_ARTIFACT_ERR_MSG.format(container_id=container_id)}. {artifacts_creation_msg}"
                )
                save_failures += 1
                checkpoint_blocked = True
                continue

            last_successful_updated_at = finding.get("UpdatedAt")
            ingested_count += 1

            if not poll_now and not checkpoint_blocked:
                finding_id = finding.get("Id")
                if finding_updated_at > next_checkpoint_time:
                    next_checkpoint_time = finding_updated_at
                    next_checkpoint_ids = {finding_id} if finding_id else set()
                elif finding_updated_at == next_checkpoint_time and finding_id:
                    next_checkpoint_ids.add(finding_id)

        if not poll_now and last_successful_updated_at and next_checkpoint_time >= checkpoint_time:
            self._state["last_updated_time"] = next_checkpoint_time
            self._state["last_updated_ids"] = sorted(next_checkpoint_ids)
            self._state["checkpoint_version"] = consts.AWSGUARDDUTY_CHECKPOINT_VERSION

        summary = action_result.update_summary({})
        summary["save_failures"] = save_failures
        summary["successfully_ingested"] = ingested_count

        if save_failures:
            return action_result.set_status(
                phantom.APP_ERROR,
                "GuardDuty polling encountered findings that could not be persisted; the checkpoint remains before the first failure",
            )

        self.save_progress(
            f"Total findings available on the UI of AWS GuardDuty: {len(all_findings)}"
        )

        return action_result.set_status(phantom.APP_SUCCESS)

    def _make_boto_call(self, action_result, method, **kwargs):
        try:
            boto_func = getattr(self._client, method)
        except AttributeError:
            return RetVal(
                action_result.set_status(
                    phantom.APP_ERROR,
                    consts.AWSGUARDDUTY_INVALID_METHOD_ERR_MSG.format(method=method),
                ),
                None,
            )

        try:
            resp_json = boto_func(**kwargs)
        except Exception as e:
            error_message = self._get_error_message_from_exception(e)
            return RetVal(
                action_result.set_status(
                    phantom.APP_ERROR,
                    f"{consts.AWSGUARDDUTY_BOTO3_CONN_FAILED_MSG}. {error_message}",
                ),
                None,
            )

        try:
            resp_json = self._sanitize_dates(resp_json)
        except BaseException:
            return RetVal(
                action_result.set_status(
                    phantom.APP_ERROR, consts.AWSGUARDDUTY_PROCESS_RESPONSE_ERR_MSG
                ),
                None,
            )

        return phantom.APP_SUCCESS, resp_json

    def _handle_update_finding(self, param):
        """
        Updates the finding by adding or changing the feedback and comment of the finding

        :param detector_id: The ID of the detector
        :param finding_id: The ID of the finding
        :param feedback: Feedback value of the finding
        :param comment: Additional feedback about the finding
        return: Details of updated finding
        """
        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        detector_id = param["detector_id"]
        finding_ids = param["finding_id"]

        # Comma separated list handling for 'finding_id'
        finding_ids = [x.strip() for x in finding_ids.split(",")]
        finding_ids = list(filter(None, finding_ids))
        if not finding_ids:
            return action_result.set_status(
                phantom.APP_ERROR, consts.AWSGUARDDUTY_INVALID_FINDING_ID_ERR_MSG
            )

        feedback = param["feedback"]
        if feedback not in consts.AWSGUARDDUTY_FEEDBACK_LIST:
            return action_result.set_status(
                phantom.APP_ERROR, consts.AWSGUARDDUTY_INVALID_FEEDBACK_ERR_MSG
            )

        ret_val, valid_findings_ids = self._validate_findings_id(
            finding_ids, None, action_result, detector_id
        )
        if not ret_val:
            return action_result.get_status()
        self.debug_print(f"Valid finding IDs are: \n{valid_findings_ids}")

        comments = param.get("comment")
        while valid_findings_ids:
            if comments:
                ret_val, response = self._make_boto_call(
                    action_result,
                    "update_findings_feedback",
                    DetectorId=detector_id,
                    FindingIds=valid_findings_ids[: min(50, len(valid_findings_ids))],
                    Feedback=feedback,
                    Comments=comments,
                )
            else:
                ret_val, response = self._make_boto_call(
                    action_result,
                    "update_findings_feedback",
                    DetectorId=detector_id,
                    FindingIds=valid_findings_ids[: min(50, len(valid_findings_ids))],
                    Feedback=feedback,
                )

            if phantom.is_fail(ret_val):
                return action_result.get_status()

            try:
                del response["ResponseMetadata"]
            except BaseException:
                pass
            action_result.add_data(response)
            del valid_findings_ids[: min(50, len(valid_findings_ids))]

        return action_result.set_status(
            phantom.APP_SUCCESS, consts.AWSGUARDDUTY_UPDATE_FINDING_SUCC_MSG
        )

    def _validate_findings_id(self, findings_ids, record_state, action_result, detector_id):
        # Validation of the correctness of the findings_ids
        valid_finding_ids = []

        # Check for valid ID found
        valid_id_found = False

        while findings_ids:
            requested_batch = findings_ids[: min(50, len(findings_ids))]
            ret_val, res = self._make_boto_call(
                action_result, "get_findings", DetectorId=detector_id, FindingIds=requested_batch
            )

            if phantom.is_fail(ret_val):
                return False, valid_finding_ids

            findings = res.get("Findings") or []
            unresolved_ids = unresolved_finding_ids(requested_batch, findings)
            if unresolved_ids:
                action_result.set_status(
                    phantom.APP_ERROR,
                    f"The following finding IDs could not be resolved: {', '.join(unresolved_ids)}",
                )
                return False, valid_finding_ids

            if not findings:
                del findings_ids[: min(50, len(findings_ids))]
                continue

            if self.get_action_identifier() == "update_finding":
                for finding in findings:
                    if not valid_id_found:
                        valid_id_found = True
                    valid_finding_ids.append(finding["Id"])
            else:
                for finding in findings:
                    if not valid_id_found:
                        valid_id_found = True
                    finding_details = finding.get("Service")
                    if finding_details:
                        is_archived = finding_details.get("Archived")
                    else:
                        self.debug_print(
                            "No finding details for finding ID: {}".format(finding["Id"])
                        )
                        continue

                    if (is_archived and record_state == "ARCHIVED") or (
                        not is_archived and record_state == "UNARCHIVED"
                    ):
                        self.debug_print(
                            "The finding ID {} is already in {}".format(finding["Id"], record_state)
                        )
                        continue
                    valid_finding_ids.append(finding["Id"])

            del findings_ids[: min(50, len(findings_ids))]

        if not valid_id_found:
            action_result.set_status(
                phantom.APP_ERROR, consts.AWSGUARDDUTY_FINDING_ID_NOT_FOUND_ERR_MSG
            )
            return False, valid_finding_ids

        if not valid_finding_ids:
            action_result.set_status(
                phantom.APP_SUCCESS,
                consts.AWSGUARDDUTY_FINDING_ID_IN_RECORD_STATE_ERR_MSG.format(
                    record_state=record_state
                ),
            )
            return False, valid_finding_ids
        return True, valid_finding_ids

    def _handle_archive_finding(self, param):
        """
        Archives Amazon GuardDuty findings specified by the detector ID and list of finding IDs

        :param detector_id: The ID of the detector
        :param finding_id: The ID of the finding
        return: Details of archived finding
        """
        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        detector_id = param["detector_id"]
        finding_ids = param["finding_id"]

        # Comma separated list handling for 'finding_id'
        finding_ids = [x.strip() for x in finding_ids.split(",")]
        finding_ids = list(filter(None, finding_ids))
        if not finding_ids:
            return action_result.set_status(
                phantom.APP_ERROR, consts.AWSGUARDDUTY_INVALID_FINDING_ID_ERR_MSG
            )

        ret_val, valid_findings_ids = self._validate_findings_id(
            finding_ids, "ARCHIVED", action_result, detector_id
        )
        self.debug_print(f"Valid finding IDs are: \n{valid_findings_ids}")
        if not ret_val:
            return action_result.get_status()

        while valid_findings_ids:
            ret_val, response = self._make_boto_call(
                action_result,
                "archive_findings",
                DetectorId=detector_id,
                FindingIds=valid_findings_ids[: min(50, len(valid_findings_ids))],
            )
            if phantom.is_fail(ret_val):
                return action_result.get_status()

            try:
                del response["ResponseMetadata"]
            except BaseException:
                pass

            action_result.add_data(response)
            del valid_findings_ids[: min(50, len(valid_findings_ids))]

        return action_result.set_status(
            phantom.APP_SUCCESS, consts.AWSGUARDDUTY_ARCHIVE_FINDING_SUCC_MSG
        )

    def _handle_unarchive_finding(self, param):
        """
        Unarchive Amazon GuardDuty findings specified by the detector ID and list of finding IDs

        :param detector_id: The ID of the detector
        :param finding_id: The ID of the finding
        return: Details of unarchived findings
        """
        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        detector_id = param["detector_id"]
        finding_ids = param["finding_id"]

        # Comma separated list handling for 'finding_id'
        finding_ids = [x.strip() for x in finding_ids.split(",")]
        finding_ids = list(filter(None, finding_ids))
        if not finding_ids:
            return action_result.set_status(
                phantom.APP_ERROR, consts.AWSGUARDDUTY_INVALID_FINDING_ID_ERR_MSG
            )

        ret_val, valid_findings_ids = self._validate_findings_id(
            finding_ids, "UNARCHIVED", action_result, detector_id
        )
        if not ret_val:
            return action_result.get_status()
        self.debug_print(f"Valid finding IDs are: \n{valid_findings_ids}")

        while valid_findings_ids:
            ret_val, response = self._make_boto_call(
                action_result,
                "unarchive_findings",
                DetectorId=detector_id,
                FindingIds=valid_findings_ids[: min(50, len(valid_findings_ids))],
            )
            if phantom.is_fail(ret_val):
                return action_result.get_status()

            try:
                del response["ResponseMetadata"]
            except BaseException:
                pass

            action_result.add_data(response)
            del valid_findings_ids[: min(50, len(valid_findings_ids))]

        return action_result.set_status(
            phantom.APP_SUCCESS, consts.AWSGUARDDUTY_UNARCHIVE_FINDING_SUCC_MSG
        )

    def _paginator(self, method_name, limit, action_result, **kwargs):
        """
        Handles the pagination
        """

        list_items = list()
        next_token = None
        seen_tokens = set()
        page_count = 0
        dic_map = {
            "list_filters": ["FilterNames"],
            "list_ip_sets": ["IpSetIds"],
            "list_threat_intel_sets": ["ThreatIntelSetIds"],
            "list_detectors": ["DetectorIds"],
            "list_findings": ["FindingIds"],
        }

        set_name = dic_map.get(method_name)[0]
        item_limit = limit or consts.AWSGUARDDUTY_MAX_PAGINATION_ITEMS

        while True:
            page_count += 1
            if page_count > consts.AWSGUARDDUTY_MAX_PAGINATION_PAGES:
                action_result.set_status(
                    phantom.APP_ERROR,
                    f"Pagination exceeded the maximum of {consts.AWSGUARDDUTY_MAX_PAGINATION_PAGES} pages",
                )
                return None
            remaining = item_limit - len(list_items)
            request_limit = min(consts.AWSGUARDDUTY_MAX_PER_PAGE_LIMIT, remaining)
            if request_limit <= 0:
                return list_items[:item_limit]
            if next_token:
                ret_val, response = self._make_boto_call(
                    action_result,
                    method_name,
                    NextToken=next_token,
                    MaxResults=request_limit,
                    **kwargs,
                )
            else:
                ret_val, response = self._make_boto_call(
                    action_result, method_name, MaxResults=request_limit, **kwargs
                )

            if phantom.is_fail(ret_val):
                return None

            page_items = response.get(set_name, [])
            if not isinstance(page_items, list):
                action_result.set_status(
                    phantom.APP_ERROR, f"GuardDuty returned an invalid {set_name} page"
                )
                return None
            if len(page_items) > request_limit or len(list_items) + len(page_items) > item_limit:
                action_result.set_status(
                    phantom.APP_ERROR,
                    f"GuardDuty pagination exceeded the maximum of {item_limit} {set_name}",
                )
                return None
            list_items.extend(page_items)

            if limit and len(list_items) >= limit:
                return list_items[:limit]

            next_token = response.get("NextToken")
            if not next_token:
                break
            try:
                record_pagination_token(next_token, seen_tokens)
            except ValueError as exc:
                action_result.set_status(phantom.APP_ERROR, str(exc))
                return None

        return list_items

    def _handle_list_filters(self, param):
        """
        Returns a paginated list of the currently saved filters
        :param detector_id: The ID of the detector
        :param limit: Maximum results to be fetched
        """

        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        detector_id = param["detector_id"]
        limit = param.get("limit")

        # Integer validation for 'limit' action parameter
        ret_val, limit = self._validate_integer(action_result, limit, consts.AWSGUARDDUTY_LIMIT_KEY)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        kwargs = {"DetectorId": detector_id}

        list_filters = self._paginator("list_filters", limit, action_result, **kwargs)

        if list_filters is None:
            return action_result.get_status()

        for filter in list_filters:
            ret_val, res = self._make_boto_call(
                action_result, "get_filter", DetectorId=detector_id, FilterName=filter
            )

            if phantom.is_fail(ret_val):
                return action_result.get_status()
            try:
                del res["ResponseMetadata"]
            except BaseException:
                pass
            res["FilterName"] = filter
            action_result.add_data(res)

        summary = action_result.update_summary({})
        summary["total_filters"] = action_result.get_data_size()

        return action_result.set_status(phantom.APP_SUCCESS)

    def _handle_run_query(self, param):
        """
        Fetches all the findings controlled by the filters which are provided as input

        :param detector_id: The ID of the detector
        :param instance_id: The ID of the EC2 instance
        :param severity: The severity of a finding
        :param public_ip: Public IP address of the EC2 instance
        :param private_ip: Private IP address of the EC2 instance
        :param limit: Maximum results to be fetched
        """

        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        detector_id = param["detector_id"]
        instance_id = param.get("instance_id")
        severity = param.get("severity")
        if severity:
            severity = severity_criterion(severity)
            if severity is None:
                return action_result.set_status(
                    phantom.APP_ERROR, consts.AWSGUARDDUTY_INVALID_SEVERITY_ERR_MSG
                )

        public_ip = param.get("public_ip")
        private_ip = param.get("private_ip")
        limit = param.get("limit")

        # Integer validation for 'limit' action parameter
        ret_val, limit = self._validate_integer(action_result, limit, consts.AWSGUARDDUTY_LIMIT_KEY)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        criterion = {}
        finding_criteria = {"Criterion": criterion}

        if instance_id:
            criterion.update({"resource.instanceDetails.instanceId": {"Eq": [instance_id]}})

        if severity:
            criterion.update({"severity": severity})

        if public_ip:
            criterion.update(
                {"resource.instanceDetails.networkInterfaces.publicIp": {"Eq": [public_ip]}}
            )

        if private_ip:
            criterion.update(
                {
                    "resource.instanceDetails.networkInterfaces.privateIpAddresses.privateIpAddress": {
                        "Eq": [private_ip]
                    }
                }
            )

        kwargs = {"DetectorId": detector_id, "FindingCriteria": finding_criteria}

        list_findings = self._paginator("list_findings", limit, action_result, **kwargs)

        if list_findings is None:
            return action_result.get_status()

        while list_findings:
            ret_val, res = self._make_boto_call(
                action_result,
                "get_findings",
                DetectorId=detector_id,
                FindingIds=list_findings[: min(50, len(list_findings))],
            )

            if phantom.is_fail(ret_val):
                return action_result.get_status()

            try:
                del res["ResponseMetadata"]
            except BaseException:
                pass

            findings_data = res.get("Findings")

            for finding in findings_data:
                if finding.get("Severity") is not None:
                    numeric_severity = finding["Severity"]
                    finding["SeverityValue"] = numeric_severity
                    finding["Severity"] = severity_label(numeric_severity) or numeric_severity
                action_result.add_data(finding)

            del list_findings[: min(50, len(list_findings))]

        summary = action_result.update_summary({})
        summary["total_findings"] = action_result.get_data_size()

        return action_result.set_status(phantom.APP_SUCCESS)

    def _handle_list_threats(self, param):
        """
        Lists the ThreatIntelSets of the GuardDuty service specified by the detector ID
        :param detector_id: The ID of the detector
        :param limit: Maximum results to be fetched
        """

        self.save_progress(f"In action handler for: {self.get_action_identifier()}")

        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        detector_id = param["detector_id"]
        limit = param.get("limit")

        # Integer validation for 'limit' action parameter
        ret_val, limit = self._validate_integer(action_result, limit, consts.AWSGUARDDUTY_LIMIT_KEY)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        kwargs = {"DetectorId": detector_id}

        list_threats = self._paginator("list_threat_intel_sets", limit, action_result, **kwargs)

        if list_threats is None:
            return action_result.get_status()

        for threat in list_threats:
            ret_val, res = self._make_boto_call(
                action_result,
                "get_threat_intel_set",
                DetectorId=detector_id,
                ThreatIntelSetId=threat,
            )

            if phantom.is_fail(ret_val):
                return action_result.get_status()

            try:
                del res["ResponseMetadata"]
            except BaseException:
                pass

            res["ThreatIntelSetId"] = threat
            action_result.add_data(res)

        summary = action_result.update_summary({})
        summary["total_threats"] = action_result.get_data_size()

        return action_result.set_status(phantom.APP_SUCCESS)

    def _handle_list_ip_sets(self, param):
        """
        Lists the IPSets of the GuardDuty service specified by the detector ID
        :param detector_id: The ID of the detector
        :param limit: Maximum results to be fetched
        """

        self.save_progress(f"In action handler for: {self.get_action_identifier()}")

        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        detector_id = param["detector_id"]
        limit = param.get("limit")

        # Integer validation for 'limit' action parameter
        ret_val, limit = self._validate_integer(action_result, limit, consts.AWSGUARDDUTY_LIMIT_KEY)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        kwargs = {"DetectorId": detector_id}

        list_ip_sets = self._paginator("list_ip_sets", limit, action_result, **kwargs)

        if list_ip_sets is None:
            return action_result.get_status()

        for ip_set in list_ip_sets:
            ret_val, res = self._make_boto_call(
                action_result, "get_ip_set", DetectorId=detector_id, IpSetId=ip_set
            )

            if phantom.is_fail(ret_val):
                return action_result.get_status()

            try:
                del res["ResponseMetadata"]
            except BaseException:
                pass

            res["IpSetId"] = ip_set
            action_result.add_data(res)

        summary = action_result.update_summary({})
        summary["total_ip_sets"] = action_result.get_data_size()

        return action_result.set_status(phantom.APP_SUCCESS)

    def _handle_list_detectors(self, param):
        """
        Lists detectorIds of all the existing Amazon GuardDuty detector resources
        """

        action_result = self.add_action_result(
            ActionResult(self._sanitize_action_parameters(param))
        )

        if phantom.is_fail(self._create_client(action_result, param)):
            return action_result.get_status()

        list_detectors = self._paginator("list_detectors", None, action_result)

        if list_detectors is None:
            return action_result.get_status()

        for detector in list_detectors:
            ret_val, res = self._make_boto_call(action_result, "get_detector", DetectorId=detector)

            if phantom.is_fail(ret_val):
                return action_result.get_status()

            try:
                del res["ResponseMetadata"]
            except BaseException:
                pass

            res["DetectorId"] = detector
            action_result.add_data(res)

        summary = action_result.update_summary({})
        summary["total_detectors"] = action_result.get_data_size()

        return action_result.set_status(phantom.APP_SUCCESS)

    def handle_action(self, param):
        self.debug_print("action_id", self.get_action_identifier())

        # Dictionary mapping each action with its corresponding actions
        action_mapping = {
            "test_connectivity": self._handle_test_connectivity,
            "on_poll": self._handle_on_poll,
            "update_finding": self._handle_update_finding,
            "archive_finding": self._handle_archive_finding,
            "list_filters": self._handle_list_filters,
            "list_threats": self._handle_list_threats,
            "list_ip_sets": self._handle_list_ip_sets,
            "list_detectors": self._handle_list_detectors,
            "unarchive_finding": self._handle_unarchive_finding,
            "run_query": self._handle_run_query,
        }

        action = self.get_action_identifier()
        action_execution_status = phantom.APP_SUCCESS

        if action in action_mapping:
            action_function = action_mapping[action]
            action_execution_status = action_function(param)

        return action_execution_status

    def _handle_get_ec2_role(self):
        session = Session(region_name=self._region)
        credentials = session.get_credentials()
        return credentials

    def initialize(self):
        self._state = self.load_state()

        # Fetching the Python major version
        try:
            self._python_version = int(sys.version_info[0])
        except BaseException:
            return self.set_status(
                phantom.APP_ERROR, consts.AWSGUARDDUTY_ERR_FETCHING_PYTHON_VERSION_MSG
            )

        config = self.get_config()

        self._days = config.get("poll_now_days", consts.AWSGUARDDUTY_POLL_NOW_DAYS)

        # Integer validation for 'poll_now_days' configuration parameter
        ret_val, self._days = self._validate_integer(
            self, self._days, consts.AWSGUARDDUTY_POLL_NOW_DAYS_KEY
        )
        if phantom.is_fail(ret_val):
            return self.get_status()

        self._filter_name = config.get("filter_name")
        self._region = consts.AWSGUARDDUTY_REGION_DICT.get(config[consts.AWSGUARDDUTY_JSON_REGION])

        self._proxy = {}
        env_vars = config.get("_reserved_environment_variables", {})
        if "HTTP_PROXY" in env_vars:
            self._proxy["http"] = env_vars["HTTP_PROXY"]["value"]
        if "HTTPS_PROXY" in env_vars:
            self._proxy["https"] = env_vars["HTTPS_PROXY"]["value"]

        if config.get("use_role"):
            credentials = self._handle_get_ec2_role()
            if not credentials:
                return self.set_status(phantom.APP_ERROR, "Failed to get EC2 role credentials")
            self._access_key = credentials.access_key
            self._secret_key = credentials.secret_key
            self._session_token = credentials.token

            return phantom.APP_SUCCESS

        self._access_key = config.get("access_key")
        self._secret_key = config.get("secret_key")

        if not (self._access_key and self._secret_key):
            return self.set_status(phantom.APP_ERROR, consts.AWSGUARDDUTY_BAD_ASSET_CONFIG_ERR_MSG)

        return phantom.APP_SUCCESS

    def finalize(self):
        # Save the state, this data is saved across actions and app upgrades
        self.save_state(self._state)
        return phantom.APP_SUCCESS


if __name__ == "__main__":
    import argparse

    import pudb

    pudb.set_trace()

    argparser = argparse.ArgumentParser()

    argparser.add_argument("input_test_json", help="Input Test JSON file")
    argparser.add_argument("-u", "--username", help="username", required=False)
    argparser.add_argument("-p", "--password", help="password", required=False)

    args = argparser.parse_args()
    session_id = None

    username = args.username
    password = args.password

    if username is not None and password is None:
        # User specified a username but not a password, so ask
        import getpass

        password = getpass.getpass("Password: ")

    if username and password:
        try:
            login_url = BaseConnector._get_phantom_base_url() + "/login"
            print("Accessing the Login page")
            r = requests.get(login_url, verify=False)
            csrftoken = r.cookies["csrftoken"]

            data = dict()
            data["username"] = username
            data["password"] = password
            data["csrfmiddlewaretoken"] = csrftoken

            headers = dict()
            headers["Cookie"] = "csrftoken=" + csrftoken
            headers["Referer"] = login_url

            print("Logging into Platform to get the session id")
            r2 = requests.post(login_url, verify=False, data=data, headers=headers)
            session_id = r2.cookies["sessionid"]
        except Exception as e:
            print(f"Unable to get session id from the platform. Error: {e!s}")
            exit(1)

    with open(args.input_test_json) as f:
        in_json = f.read()
        in_json = json.loads(in_json)
        print(json.dumps(in_json, indent=4))

        connector = AwsGuarddutyConnector()
        connector.print_progress_message = True

        if session_id is not None:
            in_json["user_session_token"] = session_id
            connector._set_csrf_info(csrftoken, headers["Referer"])

        ret_val = connector._handle_action(json.dumps(in_json), None)
        print(json.dumps(json.loads(ret_val), indent=4))

    exit(0)
