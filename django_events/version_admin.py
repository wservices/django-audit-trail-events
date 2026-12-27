"""EventVersionAdmin — django-reversion-like history & recovery using the events app.

Provides per-object change history, revert-to-previous-version, and
recover-deleted-objects functionality in the Django admin, backed entirely
by AuditEvent records in the events database.

Usage::

    from django_events.version_admin import EventVersionAdmin

    @admin.register(MyModel)
    class MyModelAdmin(EventVersionAdmin, admin.ModelAdmin):
        ...
"""
from __future__ import annotations

import logging
from decimal import Decimal

from django.contrib import admin, messages
from django.contrib.admin.utils import unquote
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404, HttpResponseRedirect
from django.template.response import TemplateResponse
from django.urls import path, reverse
from django.utils.text import capfirst

from django_events.conf import event_db
from django_events.models import AuditEvent

logger = logging.getLogger(__name__)


class EventVersionAdmin:
    """Mixin for ModelAdmin that adds event-based history and recovery views.

    Must appear **before** the concrete admin class in the MRO::

        class RiskAdmin(EventVersionAdmin, admin.ModelAdmin): ...
    """

    change_list_template = "admin/events/change_list.html"
    object_history_template = "admin/events/object_history.html"

    # ------------------------------------------------------------------
    # URL registration
    # ------------------------------------------------------------------

    def get_urls(self):
        urls = super().get_urls()
        info = self.opts.app_label, self.opts.model_name
        custom = [
            path(
                "recover/",
                self.admin_site.admin_view(self.recover_list_view),
                name="%s_%s_recover_list" % info,
            ),
            path(
                "recover/<str:event_id>/",
                self.admin_site.admin_view(self.recover_form_view),
                name="%s_%s_recover_form" % info,
            ),
            path(
                "<path:object_id>/history/<str:event_id>/",
                self.admin_site.admin_view(self.event_detail_view),
                name="%s_%s_event_detail" % info,
            ),
            path(
                "<path:object_id>/history/<str:event_id>/revert/<str:target>/",
                self.admin_site.admin_view(self.revert_view),
                name="%s_%s_revert" % info,
            ),
        ]
        return custom + urls

    # ------------------------------------------------------------------
    # Template helpers
    # ------------------------------------------------------------------

    def _base_change_list_template(self):
        """Return the change_list_template defined by the next class in MRO."""
        found = False
        for cls in type(self).__mro__:
            if cls is EventVersionAdmin:
                found = True
                continue
            if found and "change_list_template" in cls.__dict__:
                return cls.__dict__["change_list_template"]
        return "admin/change_list.html"

    # ------------------------------------------------------------------
    # Event query helpers
    # ------------------------------------------------------------------

    def _get_table_name(self):
        return self.model._meta.db_table

    def _exists_outside_queryset(self, object_id):
        """Whether an object that ``get_queryset`` hides from the user exists."""
        try:
            return self.model._base_manager.filter(pk=object_id).exists()
        except (TypeError, ValueError, ValidationError):
            return False

    def _get_events_for_object(self, object_id):
        return (
            AuditEvent.objects.using(event_db())
            .filter(table_name=self._get_table_name(), object_id=str(object_id))
            .order_by("-id")
        )

    # ------------------------------------------------------------------
    # M2M helpers
    # ------------------------------------------------------------------

    def _get_m2m_fields(self):
        return list(self.model._meta.many_to_many)

    def _compute_m2m_state(self, object_id, up_to_event_id=None):
        """Reconstruct M2M state at a point in time from LINK/UNLINK events.

        Returns ``{field_name: [pk, ...]}``.  Takes the ``object_after_change``
        from the most recent LINK/UNLINK event for each field.
        """
        qs = AuditEvent.objects.using(event_db()).filter(
            table_name=self._get_table_name(),
            object_id=str(object_id),
            action__in=[AuditEvent.Action.LINK, AuditEvent.Action.UNLINK],
        )
        if up_to_event_id:
            qs = qs.filter(id__lte=up_to_event_id)

        state: dict[str, list] = {}
        seen: set[str] = set()
        for event in qs.order_by("-id"):
            after = event.object_after_change or {}
            for field_name, pks in after.items():
                if field_name not in seen:
                    seen.add(field_name)
                    state[field_name] = pks if isinstance(pks, list) else []
        return state

    def _check_m2m_integrity(self, m2m_state):
        """Check which M2M related objects still exist.

        Returns ``{field_name: {"verbose_name": str, "entries": [...]}}``
        """
        m2m_fields = {f.name: f for f in self._get_m2m_fields()}
        result = {}
        for field_name, pk_list in m2m_state.items():
            field = m2m_fields.get(field_name)
            if not field:
                continue
            related = field.related_model
            existing = {
                obj.pk: str(obj)
                for obj in related.objects.filter(pk__in=pk_list)
            }
            entries = []
            for pk in pk_list:
                if pk in existing:
                    entries.append({"pk": pk, "exists": True, "display": existing[pk]})
                else:
                    entries.append({
                        "pk": pk,
                        "exists": False,
                        "display": f"[MISSING {related._meta.verbose_name} #{pk}]",
                    })
            result[field_name] = {
                "verbose_name": field.verbose_name or field_name,
                "entries": entries,
            }
        return result

    def _get_current_m2m(self, instance):
        """Return current M2M state from the live database."""
        state = {}
        for field in self._get_m2m_fields():
            state[field.name] = sorted(
                getattr(instance, field.name).values_list("pk", flat=True)
            )
        return state

    # ------------------------------------------------------------------
    # FK integrity
    # ------------------------------------------------------------------

    def _check_fk_integrity(self, snapshot):
        """Check FK references in a snapshot.

        Returns ``{field_name: {"exists": bool, "model_name": str, "pk": ..., "display": str}}``
        """
        result = {}
        for field in self.model._meta.concrete_fields:
            if not field.is_relation or not field.related_model:
                continue
            fk_value = snapshot.get(field.name)
            if fk_value is None:
                continue
            related = field.related_model
            try:
                obj = related.objects.get(pk=fk_value)
                result[field.name] = {
                    "exists": True,
                    "model_name": related._meta.verbose_name,
                    "pk": fk_value,
                    "display": str(obj),
                }
            except related.DoesNotExist:
                result[field.name] = {
                    "exists": False,
                    "model_name": related._meta.verbose_name,
                    "pk": fk_value,
                    "display": f"[MISSING {related._meta.verbose_name} #{fk_value}]",
                }
        return result

    # ------------------------------------------------------------------
    # Snapshot annotation for templates
    # ------------------------------------------------------------------

    def _annotate_fields(self, snapshot, current_snapshot=None, before_snapshot=None):
        """Build a list of annotated field dicts for template rendering.

        Each entry: ``{name, verbose_name, value, display, is_fk, fk_exists,
        changed, current_value, current_display, before_value, before_display}``

        *before_snapshot* is the object state **before** the event (``object_before_change``).
        """
        fk_info = self._check_fk_integrity(snapshot)
        field_map = {f.name: f for f in self.model._meta.concrete_fields}

        # Also build FK info for current and before snapshots
        current_fk_info = {}
        if current_snapshot:
            current_fk_info = self._check_fk_integrity(current_snapshot)
        before_fk_info = {}
        if before_snapshot:
            before_fk_info = self._check_fk_integrity(before_snapshot)

        fields = []
        key_sources = list(snapshot.keys())
        if current_snapshot:
            key_sources += list(current_snapshot.keys())
        if before_snapshot:
            key_sources += list(before_snapshot.keys())
        all_keys = sorted(set(key_sources))

        for key in all_keys:
            field_obj = field_map.get(key)
            value = snapshot.get(key)

            entry = {
                "name": key,
                "verbose_name": str(getattr(field_obj, "verbose_name", key)).capitalize() if field_obj else key,
                "value": value,
            }

            # FK display for the "after" value
            if key in fk_info:
                info = fk_info[key]
                entry["is_fk"] = True
                entry["fk_exists"] = info["exists"]
                entry["display"] = info["display"]
            else:
                entry["is_fk"] = False
                entry["fk_exists"] = None
                entry["display"] = str(value) if value is not None else "—"

            # Before-event state
            if before_snapshot is not None:
                before_value = before_snapshot.get(key)
                entry["before_value"] = before_value
                entry["event_changed"] = before_value != value
                if key in before_fk_info:
                    entry["before_display"] = before_fk_info[key]["display"]
                else:
                    entry["before_display"] = str(before_value) if before_value is not None else "—"
            else:
                entry["before_value"] = None
                entry["before_display"] = ""
                entry["event_changed"] = False

            # Comparison with current state
            if current_snapshot is not None:
                current_value = current_snapshot.get(key)
                entry["current_value"] = current_value
                entry["changed"] = value != current_value
                if key in current_fk_info:
                    entry["current_display"] = current_fk_info[key]["display"]
                else:
                    entry["current_display"] = str(current_value) if current_value is not None else "—"
            else:
                entry["current_value"] = None
                entry["current_display"] = ""
                entry["changed"] = False

            fields.append(entry)
        return fields

    # ------------------------------------------------------------------
    # Deserialization & restoration
    # ------------------------------------------------------------------

    def _deserialize_field(self, field, value):
        """Convert a JSON-serialized value back to a Python type suitable for the field."""
        if value is None:
            return None

        field_type = field.get_internal_type()

        if field_type == "DateTimeField":
            if isinstance(value, str):
                from django.utils.dateparse import parse_datetime
                from django.utils import timezone
                parsed = parse_datetime(value)
                if parsed and timezone.is_naive(parsed):
                    parsed = timezone.make_aware(parsed)
                return parsed
            return value

        if field_type == "DateField":
            if isinstance(value, str):
                from django.utils.dateparse import parse_date
                return parse_date(value)
            return value

        if field_type == "DecimalField":
            return Decimal(str(value)) if value is not None else None

        if field_type in ("IntegerField", "BigAutoField", "AutoField",
                          "SmallIntegerField", "PositiveIntegerField",
                          "PositiveSmallIntegerField", "BigIntegerField",
                          "ForeignKey"):
            try:
                return int(value)
            except (TypeError, ValueError):
                return value

        if field_type == "FloatField":
            return float(value)

        if field_type == "BooleanField":
            return bool(value)

        return value

    def _editable_fields(self, request, obj):
        """Names of the fields the user may set in the admin form, or None for all.

        A revert or a recovery writes to the model directly, so without this it
        would also restore what the form hides or shows as read-only, such as a
        withdrawn superuser flag.
        """
        if request.user.is_superuser:
            return None
        return set(self.get_form(request, obj, change=True).base_fields)

    def _warn_skipped(self, request, skipped):
        if skipped:
            messages.warning(
                request,
                "Not restored, as you may not edit these fields: " + ", ".join(sorted(skipped)),
            )

    def _restore_object(self, snapshot, object_id=None, is_recovery=False, request=None):
        """Restore a model instance from a snapshot dict.

        For revert: updates the existing object (``object_id`` required).
        For recovery: creates a new object with the original PK.
        With *request*, only fields the user may edit are written.

        Returns the saved instance.
        """
        from django_events.tracking import _excluded_fields_for, _model_to_dict

        excluded = _excluded_fields_for(self.model)
        field_map = {f.name: f for f in self.model._meta.concrete_fields}
        kwargs = {}
        editable = None
        if request is not None:
            target = self.model() if is_recovery else self.model.objects.get(pk=object_id)
            editable = self._editable_fields(request, target)
        current = {} if is_recovery or editable is None else _model_to_dict(target)
        skipped = set()

        for field_name, value in snapshot.items():
            if field_name in excluded:
                continue
            if editable is not None and field_name not in editable and not (
                is_recovery and field_name == self.model._meta.pk.name
            ):
                if field_name in field_map and (is_recovery or current.get(field_name) != value):
                    skipped.add(field_name)
                continue
            field_obj = field_map.get(field_name)
            if not field_obj:
                continue

            # Skip auto_now / auto_now_add fields
            if getattr(field_obj, "auto_now", False):
                continue
            if getattr(field_obj, "auto_now_add", False) and not is_recovery:
                continue

            # Skip PK on revert (don't change it)
            if field_obj.primary_key and not is_recovery:
                continue

            deserialized = self._deserialize_field(field_obj, value)

            # FK integrity check: set nullable FKs to None if target is missing
            if field_obj.is_relation and field_obj.related_model and deserialized is not None:
                if not field_obj.related_model.objects.filter(pk=deserialized).exists():
                    if field_obj.null:
                        deserialized = None
                    else:
                        raise ValueError(
                            f"Cannot restore: {field_obj.verbose_name} references "
                            f"non-existent {field_obj.related_model._meta.verbose_name} "
                            f"#{value}"
                        )

            # Use attname for FK fields (reporter_id instead of reporter)
            attr = field_obj.attname if field_obj.is_relation else field_obj.name
            kwargs[attr] = deserialized

        if is_recovery:
            instance = self.model(**kwargs)
            instance.save()

            # Restore auto_now_add fields (e.g. created_at) to original values
            auto_now_add_updates = {}
            for fname, val in snapshot.items():
                if editable is not None and fname not in editable:
                    continue
                fobj = field_map.get(fname)
                if fobj and getattr(fobj, "auto_now_add", False) and val is not None:
                    auto_now_add_updates[fname] = self._deserialize_field(fobj, val)
            if auto_now_add_updates:
                self.model.objects.filter(pk=instance.pk).update(**auto_now_add_updates)
                instance.refresh_from_db()
        else:
            instance = self.model.objects.get(pk=object_id)
            for attr, val in kwargs.items():
                setattr(instance, attr, val)
            instance.save()

        if request is not None:
            self._warn_skipped(request, skipped)

        # Rebuild MPTT tree if applicable
        try:
            from mptt.models import MPTTModel
            if isinstance(instance, MPTTModel):
                self.model.objects.rebuild()
        except ImportError:
            pass

        return instance

    def _restore_m2m(self, instance, m2m_state, request=None):
        """Restore M2M relationships, skipping missing related objects.

        With *request*, only relations the user may edit are written.
        """
        m2m_fields = {f.name: f for f in self._get_m2m_fields()}
        if request is not None:
            editable = self._editable_fields(request, instance)
            if editable is not None:
                self._warn_skipped(request, set(m2m_state) & set(m2m_fields) - editable)
                m2m_fields = {name: f for name, f in m2m_fields.items() if name in editable}
        for field_name, pk_list in m2m_state.items():
            field = m2m_fields.get(field_name)
            if not field:
                continue
            existing_pks = set(
                field.related_model.objects.filter(pk__in=pk_list).values_list("pk", flat=True)
            )
            getattr(instance, field_name).set(existing_pks)

    # ------------------------------------------------------------------
    # Views
    # ------------------------------------------------------------------

    def changelist_view(self, request, extra_context=None):
        extra_context = extra_context or {}
        extra_context["has_recover_permission"] = (
            self.has_add_permission(request) and self.has_change_permission(request)
        )
        extra_context["base_change_list_template"] = self._base_change_list_template()
        return super().changelist_view(request, extra_context=extra_context)

    def history_view(self, request, object_id, extra_context=None):
        obj = self.get_object(request, unquote(object_id))
        if obj is None:
            return self._get_obj_does_not_exist_redirect(
                request, self.opts, object_id
            )
        if not self.has_view_or_change_permission(request, obj):
            raise PermissionDenied

        events = self._get_events_for_object(unquote(object_id))[:200]
        event_list = []
        for ev in events:
            event_list.append({
                "event": ev,
                "timestamp": ev.timestamp,
                "user": ev.user_name or ev.user_login,
                "action": ev.get_action_display(),
                "action_code": ev.action,
                "description": ev.description[:120] if ev.description else "",
                "event_id": str(ev.id),
            })

        context = {
            **self.admin_site.each_context(request),
            "title": f"Event history: {obj}",
            "event_list": event_list,
            "object": obj,
            "object_id": object_id,
            "opts": self.opts,
            "module_name": str(capfirst(self.opts.verbose_name_plural)),
            "preserved_filters": self.get_preserved_filters(request),
            **(extra_context or {}),
        }
        return TemplateResponse(
            request,
            self.object_history_template or "admin/events/object_history.html",
            context,
        )

    def event_detail_view(self, request, object_id, event_id):
        unquoted_id = unquote(object_id)
        obj = self.get_object(request, unquoted_id)
        if not self.has_view_or_change_permission(request, obj):
            raise PermissionDenied
        if obj is None and self._exists_outside_queryset(unquoted_id):
            raise Http404("Audit event not found.")
        try:
            event = AuditEvent.objects.using(event_db()).get(
                id=event_id,
                table_name=self._get_table_name(),
                object_id=str(unquoted_id),
            )
        except (AuditEvent.DoesNotExist, ValidationError, ValueError):
            raise Http404("Audit event not found.")

        # Target snapshot: what the object looked like at this event
        if event.action == AuditEvent.Action.DELETE:
            target_snapshot = event.object_before_change or {}
        else:
            target_snapshot = event.object_after_change or {}

        # Current snapshot for comparison
        current_snapshot = None
        if obj is not None:
            from django_events.tracking import _model_to_dict
            current_snapshot = _model_to_dict(obj)

        has_perm = obj is not None and self.has_change_permission(request, obj)
        before_snapshot = event.object_before_change if event.action != AuditEvent.Action.CREATE else None
        can_revert_before = has_perm and bool(before_snapshot)
        can_revert_after = (
            has_perm
            and event.action in (AuditEvent.Action.CREATE, AuditEvent.Action.UPDATE)
            and bool(target_snapshot)
        )

        fields = self._annotate_fields(target_snapshot, current_snapshot, before_snapshot) if target_snapshot else []
        m2m_state = self._compute_m2m_state(object_id, up_to_event_id=event_id)
        m2m_integrity = self._check_m2m_integrity(m2m_state)

        # Current M2M for comparison
        current_m2m = self._get_current_m2m(obj) if obj else {}

        context = {
            **self.admin_site.each_context(request),
            "title": f"Event: {event.get_action_display()} at {event.timestamp:%Y-%m-%d %H:%M:%S}" if event.timestamp else "Event detail",
            "event": event,
            "object": obj,
            "object_id": object_id,
            "event_id": event_id,
            "fields": fields,
            "has_before": before_snapshot is not None,
            "changes": event.object_changes or [],
            "m2m_integrity": m2m_integrity,
            "current_m2m": current_m2m,
            "can_revert_before": can_revert_before,
            "can_revert_after": can_revert_after,
            "is_link_unlink": event.action in (AuditEvent.Action.LINK, AuditEvent.Action.UNLINK),
            "opts": self.opts,
            "preserved_filters": self.get_preserved_filters(request),
        }
        return TemplateResponse(request, "admin/events/event_detail.html", context)

    def revert_view(self, request, object_id, event_id, target="after"):
        """Revert an object to the state before or after a specific event.

        *target* is ``"before"`` or ``"after"``.
        """
        if target not in ("before", "after"):
            raise Http404("Invalid revert target.")

        unquoted_id = unquote(object_id)
        obj = self.get_object(request, unquoted_id)
        if obj is None:
            return self._get_obj_does_not_exist_redirect(request, self.opts, object_id)
        if not self.has_change_permission(request, obj):
            raise PermissionDenied

        try:
            event = AuditEvent.objects.using(event_db()).get(
                id=event_id,
                table_name=self._get_table_name(),
                object_id=str(unquoted_id),
            )
        except (AuditEvent.DoesNotExist, ValidationError, ValueError):
            raise Http404("Audit event not found.")

        if target == "before":
            target_snapshot = event.object_before_change or {}
            target_label = "before"
        else:
            target_snapshot = event.object_after_change or {}
            target_label = "after"

        if not target_snapshot:
            messages.error(request, f"No '{target_label}' snapshot data available for this event.")
            return HttpResponseRedirect(
                reverse(f"admin:{self.opts.app_label}_{self.opts.model_name}_history", args=[object_id])
            )

        if request.method == "POST":
            try:
                self._restore_object(target_snapshot, object_id=unquote(object_id), request=request)
                instance = self.model.objects.get(pk=unquote(object_id))
                m2m_state = self._compute_m2m_state(object_id, up_to_event_id=event_id)
                if m2m_state:
                    self._restore_m2m(instance, m2m_state, request=request)
                if hasattr(instance, "updated_by_id"):
                    self.model.objects.filter(pk=instance.pk).update(updated_by=request.user)
                messages.success(
                    request,
                    f"Successfully reverted {self.opts.verbose_name} to state "
                    f"{target_label} event at {event.timestamp:%Y-%m-%d %H:%M:%S}.",
                )
                return HttpResponseRedirect(
                    reverse(f"admin:{self.opts.app_label}_{self.opts.model_name}_change", args=[object_id])
                )
            except Exception as exc:
                messages.error(request, f"Revert failed: {exc}")

        # GET — show confirmation page
        from django_events.tracking import _model_to_dict
        current_snapshot = _model_to_dict(obj)
        fields = self._annotate_fields(target_snapshot, current_snapshot)
        m2m_state = self._compute_m2m_state(object_id, up_to_event_id=event_id)
        m2m_integrity = self._check_m2m_integrity(m2m_state)
        current_m2m = self._get_current_m2m(obj)

        context = {
            **self.admin_site.each_context(request),
            "title": f"Revert to state {target_label} event at {event.timestamp:%Y-%m-%d %H:%M:%S}" if event.timestamp else "Revert",
            "event": event,
            "object": obj,
            "object_id": object_id,
            "event_id": event_id,
            "target": target_label,
            "fields": fields,
            "m2m_integrity": m2m_integrity,
            "current_m2m": current_m2m,
            "opts": self.opts,
            "preserved_filters": self.get_preserved_filters(request),
        }
        return TemplateResponse(request, "admin/events/revert_form.html", context)

    def recover_list_view(self, request):
        if not (self.has_add_permission(request) and self.has_change_permission(request)):
            raise PermissionDenied

        delete_events = (
            AuditEvent.objects.using(event_db())
            .filter(table_name=self._get_table_name(), action=AuditEvent.Action.DELETE)
            .order_by("-id")[:200]
        )

        # Batch check which objects already exist
        object_ids = [ev.object_id for ev in delete_events]
        existing_ids = set(
            str(pk) for pk in self.model.objects.filter(pk__in=object_ids).values_list("pk", flat=True)
        )

        event_list = []
        for ev in delete_events:
            snapshot = ev.object_before_change or {}
            # Try to build a display name from the snapshot
            display = self._snapshot_display_name(snapshot, ev.object_id)
            event_list.append({
                "event": ev,
                "timestamp": ev.timestamp,
                "user": ev.user_name or ev.user_login,
                "object_id": ev.object_id,
                "display": display,
                "already_exists": ev.object_id in existing_ids,
                "event_id": str(ev.id),
            })

        context = {
            **self.admin_site.each_context(request),
            "title": f"Recover deleted {self.opts.verbose_name_plural}",
            "event_list": event_list,
            "opts": self.opts,
            "preserved_filters": self.get_preserved_filters(request),
        }
        return TemplateResponse(request, "admin/events/recover_list.html", context)

    def recover_form_view(self, request, event_id):
        if not (self.has_add_permission(request) and self.has_change_permission(request)):
            raise PermissionDenied

        try:
            event = AuditEvent.objects.using(event_db()).get(
                id=event_id,
                table_name=self._get_table_name(),
                action=AuditEvent.Action.DELETE,
            )
        except (AuditEvent.DoesNotExist, ValidationError, ValueError):
            raise Http404("Deletion event not found.")
        snapshot = event.object_before_change

        if not snapshot:
            messages.error(request, "No snapshot data available for this deletion event.")
            return HttpResponseRedirect(
                reverse(f"admin:{self.opts.app_label}_{self.opts.model_name}_recover_list")
            )

        if request.method == "POST":
            try:
                instance = self._restore_object(snapshot, is_recovery=True, request=request)
                m2m_state = self._compute_m2m_state(event.object_id, up_to_event_id=event_id)
                if m2m_state:
                    self._restore_m2m(instance, m2m_state, request=request)
                messages.success(
                    request,
                    f"Successfully recovered {self.opts.verbose_name} #{instance.pk}.",
                )
                return HttpResponseRedirect(
                    reverse(
                        f"admin:{self.opts.app_label}_{self.opts.model_name}_change",
                        args=[instance.pk],
                    )
                )
            except Exception as exc:
                messages.error(request, f"Recovery failed: {exc}")

        fields = self._annotate_fields(snapshot)
        m2m_state = self._compute_m2m_state(event.object_id, up_to_event_id=event_id)
        m2m_integrity = self._check_m2m_integrity(m2m_state)

        context = {
            **self.admin_site.each_context(request),
            "title": f"Recover deleted {self.opts.verbose_name} #{event.object_id}",
            "event": event,
            "event_id": event_id,
            "snapshot": snapshot,
            "fields": fields,
            "m2m_integrity": m2m_integrity,
            "opts": self.opts,
            "preserved_filters": self.get_preserved_filters(request),
        }
        return TemplateResponse(request, "admin/events/recover_form.html", context)

    # ------------------------------------------------------------------
    # Display helpers
    # ------------------------------------------------------------------

    def _snapshot_display_name(self, snapshot, object_id):
        """Build a human-readable name from a snapshot dict."""
        for key in ("name", "title", "document_number", "code", "hostname", "key", "username"):
            if key in snapshot and snapshot[key]:
                return f"{snapshot[key]} (#{object_id})"
        if "description" in snapshot and snapshot["description"]:
            desc = snapshot["description"][:60]
            return f"{desc} (#{object_id})"
        return f"#{object_id}"
