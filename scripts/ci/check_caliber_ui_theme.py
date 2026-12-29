#!/usr/bin/env python3
"""Standalone stdlib + JDK 17 AST CI validator for Caliber Design System v2.0 theme compliance.

Threat Model: This gate prevents accidental theme, typography, framing, Switch contrast, and
overlay/dialog dismiss-control regressions in reviewed PRs. It is not a Turing-complete verifier
against deliberate obfuscated evasion (e.g., dead `if (true) return;` branches or arbitrary
identifier/class shadowing).
"""

from __future__ import annotations

import atexit
import base64
import collections
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

# Full Caliber Design System v2.0 forbidden hex blocklist (0% #005596 Sapphire in Chaos*).
FORBIDDEN_HEXES = (
    "005596", "005599", "06080D", "10141C", "161C28", "F2F7FF", "FF3B4D", "2F7DFF",
    "61D4FF", "1B5FD6", "0A6FBF", "0060A8", "006EC0", "0162AB", "00E5FF", "474747",
    "484848", "083344", "06B6D4", "0B1220", "07111F", "102A31", "00263F", "AF0505",
    "FFB547", "FFC46B", "7FD8C4", "4CC2FF", "8CC8FF", "7CC4FA", "F5FDFF", "DFF5F4",
    "0EA5E9", "14B8A6", "111827", "F2F7FC",
)
_HEX_TOKEN_RE = re.compile(
    r"(?:#([0-9A-Fa-f]{8}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{3})\b|0[xX]([0-9A-Fa-f](?:_?[0-9A-Fa-f]){5,7})\b)"
)
_COLOR_RGB_RE = re.compile(
    r"(?:Color\.(?:argb\(\s*(?:0[xX][0-9A-Fa-f]+|\d+)\s*,\s*|rgb\(\s*)|(?<![A-Za-z0-9_])rgb\(\s*)"
    r"(0[xX][0-9A-Fa-f]{1,2}|\d+)\s*,\s*(0[xX][0-9A-Fa-f]{1,2}|\d+)\s*,\s*(0[xX][0-9A-Fa-f]{1,2}|\d+)\s*\)"
)
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)

_AST_HELPER_JAVA = r"""
import com.sun.source.tree.*;
import com.sun.source.util.JavacTask;
import com.sun.source.util.TreeScanner;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import javax.lang.model.element.Modifier;
import javax.lang.model.type.TypeKind;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

public final class CaliberThemeAstCheck {
    private static final Set<String> SAFE_DRAWABLE_SETTERS = Set.of("setColor", "setCornerRadius");

    private static final String[] PALETTE_FIELD_NAMES = {
        "dark", "bgPage", "bgCard", "bgInput", "bgConsole", "border",
        "textPrimary", "textSecondary", "accentPrimary", "accentOnPrimary",
        "pillOkBg", "pillOkFg", "pillWarnBg", "pillWarnFg", "pillErrBg", "pillErrFg",
        "consoleFg", "btnSecondaryBg", "btnSecondaryStroke", "btnSecondaryFg",
        "hudPillBg", "hudPillFg", "hudLabelStroke",
        "switchThumbChecked", "switchThumbUnchecked", "switchTrackChecked", "switchTrackUnchecked"
    };

    private static String sanitizeMsg(String msg) {
        if (msg == null) {
            return "unknown error";
        }
        StringBuilder sb = new StringBuilder(msg.length());
        for (int i = 0; i < msg.length(); i++) {
            char c = msg.charAt(i);
            if (c < 0x20 || c == 0x7F || c == '\u0085' || c == '\u2028' || c == '\u2029') {
                sb.append(' ');
            } else {
                sb.append(c);
            }
        }
        return sb.toString().trim();
    }

    private static final class DrawableState {
        boolean strokeValid;
        String darkToken;
        boolean tainted;
    }

    private static final class MethodState {
        final String targetParam;
        final String palParam;
        final Set<String> allowedTokens;
        final Set<String> declaredNames = new HashSet<>();
        final Map<String, DrawableState> drawables = new HashMap<>();
        final Map<String, String> colorBindings = new HashMap<>();
        int attachCount;
        String attachedVar;
        String attachedToken;

        MethodState(String targetParam, String palParam, Set<String> allowedTokens) {
            this.targetParam = targetParam;
            this.palParam = palParam;
            this.allowedTokens = allowedTokens;
            this.declaredNames.add(targetParam);
            this.declaredNames.add(palParam);
        }

        void invalidateDrawable(DrawableState ds, String name) {
            ds.strokeValid = false;
            ds.darkToken = null;
            if (name.equals(attachedVar)) {
                attachedToken = null;
            }
        }
    }

    private static final class CheckFailure extends RuntimeException {
        CheckFailure(String message) {
            super(message);
        }
    }

    private static CompilationUnitTree parseFile(
            JavaCompiler compiler, StandardJavaFileManager fm, Path file) throws IOException {
        DiagnosticCollector<JavaFileObject> diags = new DiagnosticCollector<>();
        Iterable<? extends JavaFileObject> units = fm.getJavaFileObjectsFromPaths(List.of(file));
        JavacTask task = (JavacTask) compiler.getTask(
                null, fm, diags, List.of("--release", "17", "-encoding", "UTF-8"), null, units);
        Iterable<? extends CompilationUnitTree> parsed = task.parse();
        List<CompilationUnitTree> list = new ArrayList<>();
        for (CompilationUnitTree cu : parsed) {
            list.add(cu);
        }
        for (Diagnostic<? extends JavaFileObject> d : diags.getDiagnostics()) {
            if (d.getKind() == Diagnostic.Kind.ERROR) {
                throw new CheckFailure("Java parse error at line " + d.getLineNumber() + ": " + d.getMessage(Locale.ROOT));
            }
        }
        if (list.size() != 1) {
            throw new CheckFailure("Expected 1 compilation unit, got " + list.size());
        }
        return list.get(0);
    }

    private static ClassTree findUniqueTopLevelClass(CompilationUnitTree cu, String name) {
        ClassTree match = null;
        for (Tree decl : cu.getTypeDecls()) {
            if (decl instanceof ClassTree) {
                ClassTree ct = (ClassTree) decl;
                if (ct.getKind() == Tree.Kind.CLASS && name.equals(ct.getSimpleName().toString())) {
                    if (match != null) {
                        throw new CheckFailure("Duplicate top-level class " + name);
                    }
                    match = ct;
                }
            }
        }
        if (match == null) {
            throw new CheckFailure("Missing top-level class " + name);
        }
        return match;
    }

    private static String treeName(Tree t) {
        if (t instanceof IdentifierTree) {
            return ((IdentifierTree) t).getName().toString();
        }
        if (t instanceof MemberSelectTree) {
            MemberSelectTree ms = (MemberSelectTree) t;
            String expr = treeName(ms.getExpression());
            return expr == null ? null : expr + "." + ms.getIdentifier().toString();
        }
        return null;
    }

    private static boolean typeMatches(Tree typeTree, String simple, String qualified) {
        Tree t = typeTree;
        while (t instanceof AnnotatedTypeTree || t instanceof ParameterizedTypeTree) {
            t = (t instanceof AnnotatedTypeTree)
                    ? ((AnnotatedTypeTree) t).getUnderlyingType()
                    : ((ParameterizedTypeTree) t).getType();
        }
        if (t instanceof PrimitiveTypeTree) {
            String pName = t.toString();
            return simple.equals(pName) || qualified.equals(pName);
        }
        String name = treeName(t);
        return simple.equals(name) || qualified.equals(name);
    }

    private static MethodTree findUniqueMethod(
            ClassTree ct, String methodName, List<String[]> paramTypes, boolean requireStatic) {
        MethodTree match = null;
        for (Tree member : ct.getMembers()) {
            if (!(member instanceof MethodTree)) {
                continue;
            }
            MethodTree mt = (MethodTree) member;
            if (!methodName.equals(mt.getName().toString())) {
                continue;
            }
            if (requireStatic && !mt.getModifiers().getFlags().contains(Modifier.STATIC)) {
                continue;
            }
            List<? extends VariableTree> params = mt.getParameters();
            if (params.size() != paramTypes.size()) {
                continue;
            }
            boolean ok = true;
            for (int i = 0; i < params.size(); i++) {
                if (!typeMatches(params.get(i).getType(), paramTypes.get(i)[0], paramTypes.get(i)[1])) {
                    ok = false;
                    break;
                }
            }
            if (!ok) {
                continue;
            }
            if (match != null) {
                throw new CheckFailure("Duplicate/ambiguous method " + ct.getSimpleName() + "." + methodName);
            }
            match = mt;
        }
        if (match == null) {
            throw new CheckFailure("Missing method " + ct.getSimpleName() + "." + methodName);
        }
        return match;
    }

    private static ExpressionTree unwrapParens(ExpressionTree expr) {
        ExpressionTree cur = expr;
        while (cur instanceof ParenthesizedTree) {
            cur = ((ParenthesizedTree) cur).getExpression();
        }
        return cur;
    }

    private static boolean isDarkFlagExpr(ExpressionTree expr, String palParam) {
        ExpressionTree e = unwrapParens(expr);
        if (e instanceof MemberSelectTree) {
            MemberSelectTree ms = (MemberSelectTree) e;
            return palParam.equals(treeName(ms.getExpression()))
                    && "dark".equals(ms.getIdentifier().toString());
        }
        return false;
    }

    private static boolean isTrueLiteral(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        return e instanceof LiteralTree
                && e.getKind() == Tree.Kind.BOOLEAN_LITERAL
                && Boolean.TRUE.equals(((LiteralTree) e).getValue());
    }

    private static boolean isDarkCondition(ExpressionTree expr, String palParam) {
        return isDarkFlagExpr(expr, palParam) || isTrueLiteral(expr);
    }

    private static boolean isNewGradientDrawable(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (!(e instanceof NewClassTree)) {
            return false;
        }
        NewClassTree nc = (NewClassTree) e;
        return nc.getClassBody() == null
                && nc.getEnclosingExpression() == null
                && nc.getArguments().isEmpty()
                && typeMatches(
                        nc.getIdentifier(),
                        "GradientDrawable",
                        "android.graphics.drawable.GradientDrawable");
    }

    private static boolean isGradientDrawableType(Tree t, ExpressionTree init) {
        if (t == null) {
            // In JDK 17 JavacTask.parse(), local `var` declarations have getType() == null.
            return init != null && isNewGradientDrawable(init);
        }
        return typeMatches(t, "GradientDrawable", "android.graphics.drawable.GradientDrawable");
    }

    private static boolean isIntType(Tree t) {
        return t instanceof PrimitiveTypeTree
                && ((PrimitiveTypeTree) t).getPrimitiveTypeKind() == TypeKind.INT;
    }

    private static boolean isPositiveStrokeWidth(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (e instanceof LiteralTree) {
            Tree.Kind kind = e.getKind();
            if (kind == Tree.Kind.INT_LITERAL
                    || kind == Tree.Kind.LONG_LITERAL
                    || kind == Tree.Kind.FLOAT_LITERAL
                    || kind == Tree.Kind.DOUBLE_LITERAL) {
                Object val = ((LiteralTree) e).getValue();
                if (val instanceof Number) {
                    double d = ((Number) val).doubleValue();
                    return Double.isFinite(d) && d >= 1.0;
                }
            }
            return false;
        }
        if (e instanceof MethodInvocationTree) {
            MethodInvocationTree mi = (MethodInvocationTree) e;
            String sel = treeName(mi.getMethodSelect());
            List<? extends ExpressionTree> args = mi.getArguments();
            if ("Math.max".equals(sel) || "java.lang.Math.max".equals(sel)) {
                if (args.size() == 2) {
                    return isPositiveStrokeWidth(args.get(0)) || isPositiveStrokeWidth(args.get(1));
                }
            }
        }
        return false;
    }

    private static String resolveDarkColorToken(ExpressionTree expr, MethodState st) {
        ExpressionTree e = unwrapParens(expr);
        if (e instanceof MemberSelectTree) {
            MemberSelectTree ms = (MemberSelectTree) e;
            if (st.palParam.equals(treeName(ms.getExpression()))) {
                String field = ms.getIdentifier().toString();
                if (st.allowedTokens.contains(field)) {
                    return field;
                }
            }
            return null;
        }
        if (e instanceof ConditionalExpressionTree) {
            ConditionalExpressionTree ce = (ConditionalExpressionTree) e;
            if (isDarkCondition(ce.getCondition(), st.palParam)) {
                return resolveDarkColorToken(ce.getTrueExpression(), st);
            }
            return null;
        }
        if (e instanceof IdentifierTree) {
            return st.colorBindings.get(((IdentifierTree) e).getName().toString());
        }
        return null;
    }

    private static void checkNoMathShadow(CompilationUnitTree cu) {
        for (ImportTree imp : cu.getImports()) {
            String qn = imp.getQualifiedIdentifier().toString();
            if (imp.isStatic()) {
                if (qn.endsWith(".Math.*") && !"java.lang.Math.*".equals(qn)) {
                    throw new CheckFailure("Static import shadowing java.lang.Math disallowed: " + qn);
                }
                if ("Math".equals(qn) || (qn.endsWith(".Math") && !"java.lang.Math".equals(qn))) {
                    throw new CheckFailure("Static import shadowing Math disallowed: " + qn);
                }
            } else if ("Math".equals(qn) || (qn.endsWith(".Math") && !"java.lang.Math".equals(qn))) {
                throw new CheckFailure("Import shadowing java.lang.Math disallowed: " + qn);
            }
        }
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitClass(ClassTree t, Void p) {
                if ("Math".equals(t.getSimpleName().toString())) {
                    throw new CheckFailure("Shadowing of java.lang.Math class disallowed");
                }
                return super.visitClass(t, p);
            }

            @Override
            public Void visitVariable(VariableTree t, Void p) {
                if ("Math".equals(t.getName().toString())) {
                    throw new CheckFailure("Shadowing of java.lang.Math variable disallowed");
                }
                return super.visitVariable(t, p);
            }
        }.scan(cu, null);
    }

    private static boolean isAllowedTargetMethod(String mName, int argCount) {
        return ("getContext".equals(mName) && argCount == 0)
                || ("setTextColor".equals(mName) && argCount == 1)
                || ("setTextSize".equals(mName) && argCount == 2)
                || ("setTypeface".equals(mName) && argCount == 1)
                || ("setPadding".equals(mName) && argCount == 4);
    }

    private static boolean isIncOrDec(Tree.Kind kind) {
        return kind == Tree.Kind.PREFIX_INCREMENT
                || kind == Tree.Kind.POSTFIX_INCREMENT
                || kind == Tree.Kind.PREFIX_DECREMENT
                || kind == Tree.Kind.POSTFIX_DECREMENT;
    }

    private static String rootIdent(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (e instanceof IdentifierTree) {
            return ((IdentifierTree) e).getName().toString();
        }
        if (e instanceof MemberSelectTree) {
            return rootIdent(((MemberSelectTree) e).getExpression());
        }
        if (e instanceof ArrayAccessTree) {
            return rootIdent(((ArrayAccessTree) e).getExpression());
        }
        return null;
    }

    private static void scanSubExpr(Tree node, MethodState st) {
        if (node == null) {
            return;
        }
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitLambdaExpression(LambdaExpressionTree t, Void p) {
                throw new CheckFailure("Lambda disallowed inside dark stroke method");
            }

            @Override
            public Void visitNewClass(NewClassTree t, Void p) {
                if (t.getClassBody() != null) {
                    throw new CheckFailure("Anonymous class disallowed inside dark stroke method");
                }
                return super.visitNewClass(t, p);
            }

            @Override
            public Void visitAssignment(AssignmentTree t, Void p) {
                String root = rootIdent(t.getVariable());
                if (root != null && st.declaredNames.contains(root)) {
                    throw new CheckFailure("Mutation of tracked variable " + root);
                }
                return super.visitAssignment(t, p);
            }

            @Override
            public Void visitCompoundAssignment(CompoundAssignmentTree t, Void p) {
                String root = rootIdent(t.getVariable());
                if (root != null && st.declaredNames.contains(root)) {
                    throw new CheckFailure("Compound mutation of tracked variable " + root);
                }
                return super.visitCompoundAssignment(t, p);
            }

            @Override
            public Void visitUnary(UnaryTree t, Void p) {
                if (isIncOrDec(t.getKind())) {
                    String root = rootIdent(t.getExpression());
                    if (root != null && st.declaredNames.contains(root)) {
                        throw new CheckFailure("Inc/dec mutation of tracked variable " + root);
                    }
                }
                return super.visitUnary(t, p);
            }

            @Override
            public Void visitMethodInvocation(MethodInvocationTree t, Void p) {
                if (t.getMethodSelect() instanceof MemberSelectTree) {
                    MemberSelectTree ms = (MemberSelectTree) t.getMethodSelect();
                    String recv = treeName(ms.getExpression());
                    String mName = ms.getIdentifier().toString();
                    if (recv != null && st.targetParam.equals(recv)) {
                        if (!isAllowedTargetMethod(mName, t.getArguments().size())) {
                            throw new CheckFailure("Disallowed method call on " + recv + "." + mName);
                        }
                        scan(t.getArguments(), p);
                        return null;
                    }
                    if (recv != null && st.drawables.containsKey(recv)) {
                        throw new CheckFailure("Drawable call disallowed in sub-expression: " + recv + "." + mName);
                    }
                    // Only field reads on palParam are exempted (in visitMemberSelect); any method call fails closed.
                    scan(t.getArguments(), p);
                    scan(ms.getExpression(), p);
                    return null;
                }
                return super.visitMethodInvocation(t, p);
            }

            @Override
            public Void visitMemberSelect(MemberSelectTree t, Void p) {
                String recv = treeName(t.getExpression());
                if (recv != null && st.palParam.equals(recv)) {
                    // Pure palette field read is safe.
                    return null;
                }
                return super.visitMemberSelect(t, p);
            }

            @Override
            public Void visitIdentifier(IdentifierTree t, Void p) {
                String name = t.getName().toString();
                if (st.drawables.containsKey(name)) {
                    DrawableState ds = st.drawables.get(name);
                    ds.tainted = true;
                    st.invalidateDrawable(ds, name);
                    throw new CheckFailure("Drawable " + name + " escaped or aliased");
                }
                if (st.targetParam.equals(name) || st.palParam.equals(name)) {
                    throw new CheckFailure("Parameter " + name + " escaped or aliased");
                }
                return null;
            }
        }.scan(node, null);
    }

    private static void execExprStmt(ExpressionTree expr, MethodState st, int ifDepth) {
        if (expr instanceof MethodInvocationTree) {
            MethodInvocationTree mi = (MethodInvocationTree) expr;
            if (mi.getMethodSelect() instanceof MemberSelectTree) {
                MemberSelectTree ms = (MemberSelectTree) mi.getMethodSelect();
                String recv = treeName(ms.getExpression());
                String method = ms.getIdentifier().toString();
                List<? extends ExpressionTree> args = mi.getArguments();

                if (recv != null && st.drawables.containsKey(recv)) {
                    DrawableState ds = st.drawables.get(recv);
                    for (ExpressionTree arg : args) {
                        scanSubExpr(arg, st);
                    }
                    if ("setStroke".equals(method)) {
                        if (args.size() == 2 && isPositiveStrokeWidth(args.get(0))) {
                            String tok = resolveDarkColorToken(args.get(1), st);
                            if (tok != null && !ds.tainted) {
                                ds.strokeValid = true;
                                ds.darkToken = tok;
                                if (recv.equals(st.attachedVar)) {
                                    st.attachedToken = tok;
                                }
                            } else {
                                st.invalidateDrawable(ds, recv);
                            }
                        } else {
                            st.invalidateDrawable(ds, recv);
                        }
                        return;
                    }
                    if (SAFE_DRAWABLE_SETTERS.contains(method) && args.size() == 1) {
                        return;
                    }
                    ds.tainted = true;
                    st.invalidateDrawable(ds, recv);
                    throw new CheckFailure("Unsafe drawable method " + recv + "." + method);
                }

                if (recv != null && st.targetParam.equals(recv) && "setBackground".equals(method)) {
                    if (ifDepth != 0) {
                        throw new CheckFailure("setBackground must be unconditional");
                    }
                    st.attachCount++;
                    if (st.attachCount != 1) {
                        st.attachedToken = null;
                        st.attachedVar = null;
                        throw new CheckFailure("Expected exactly 1 setBackground call");
                    }
                    if (args.size() != 1) {
                        throw new CheckFailure("setBackground must take 1 argument");
                    }
                    ExpressionTree arg0 = unwrapParens(args.get(0));
                    if (!(arg0 instanceof IdentifierTree)) {
                        throw new CheckFailure("setBackground argument must be a tracked drawable variable");
                    }
                    String dName = ((IdentifierTree) arg0).getName().toString();
                    DrawableState ds = st.drawables.get(dName);
                    if (ds == null || ds.tainted || !ds.strokeValid || ds.darkToken == null) {
                        throw new CheckFailure("setBackground drawable lacks valid dark stroke");
                    }
                    st.attachedVar = dName;
                    st.attachedToken = ds.darkToken;
                    return;
                }

                if (recv != null && st.targetParam.equals(recv) && method.startsWith("setBackground")) {
                    throw new CheckFailure("Unexpected background call " + recv + "." + method);
                }
            } else if (mi.getMethodSelect() instanceof IdentifierTree) {
                throw new CheckFailure(
                        "Unqualified helper call disallowed in dark stroke method: "
                                + ((IdentifierTree) mi.getMethodSelect()).getName());
            }
            scanSubExpr(mi, st);
            return;
        }
        if (expr instanceof AssignmentTree) {
            AssignmentTree at = (AssignmentTree) expr;
            String root = rootIdent(at.getVariable());
            if (root != null && st.drawables.containsKey(root)) {
                DrawableState ds = st.drawables.get(root);
                ds.tainted = true;
                st.invalidateDrawable(ds, root);
                throw new CheckFailure("Reassignment of drawable " + root);
            }
            if (root != null && st.colorBindings.containsKey(root)) {
                st.colorBindings.remove(root);
                throw new CheckFailure("Reassignment of bound color variable " + root);
            }
            if (root != null && (st.targetParam.equals(root) || st.palParam.equals(root))) {
                throw new CheckFailure("Reassignment of parameter " + root);
            }
            scanSubExpr(at.getVariable(), st);
            scanSubExpr(at.getExpression(), st);
            return;
        }
        if (expr instanceof CompoundAssignmentTree) {
            CompoundAssignmentTree cat = (CompoundAssignmentTree) expr;
            String root = rootIdent(cat.getVariable());
            if (root != null && st.declaredNames.contains(root)) {
                st.colorBindings.remove(root);
                throw new CheckFailure("Compound mutation of tracked variable " + root);
            }
            scanSubExpr(cat.getVariable(), st);
            scanSubExpr(cat.getExpression(), st);
            return;
        }
        if (expr instanceof UnaryTree && isIncOrDec(expr.getKind())) {
            UnaryTree ut = (UnaryTree) expr;
            String root = rootIdent(ut.getExpression());
            if (root != null && st.declaredNames.contains(root)) {
                st.colorBindings.remove(root);
                throw new CheckFailure("Inc/dec mutation of tracked variable " + root);
            }
            scanSubExpr(ut.getExpression(), st);
            return;
        }
        throw new CheckFailure("Unsupported expression statement kind: " + expr.getKind());
    }

    private static void execStmt(
            StatementTree stmt,
            MethodState st,
            int ifDepth,
            Set<String> scopeDrawables,
            Set<String> scopeColors) {
        if (stmt instanceof EmptyStatementTree) {
            return;
        }
        if (stmt instanceof BlockTree) {
            Set<String> innerD = new HashSet<>();
            Set<String> innerC = new HashSet<>();
            for (StatementTree inner : ((BlockTree) stmt).getStatements()) {
                execStmt(inner, st, ifDepth, innerD, innerC);
            }
            for (String d : innerD) {
                st.drawables.remove(d);
            }
            for (String c : innerC) {
                st.colorBindings.remove(c);
            }
            return;
        }
        if (stmt instanceof VariableTree) {
            VariableTree vt = (VariableTree) stmt;
            String name = vt.getName().toString();
            if (st.declaredNames.contains(name)) {
                throw new CheckFailure("Variable shadowing disallowed: " + name);
            }
            st.declaredNames.add(name);
            ExpressionTree init = vt.getInitializer();
            if (isGradientDrawableType(vt.getType(), init)) {
                if (init != null && isNewGradientDrawable(init)) {
                    st.drawables.put(name, new DrawableState());
                    scopeDrawables.add(name);
                    return;
                }
                if (init != null) {
                    scanSubExpr(init, st);
                }
                return;
            }
            if (isIntType(vt.getType())) {
                if (init != null) {
                    scanSubExpr(init, st);
                    String tok = resolveDarkColorToken(init, st);
                    if (tok != null) {
                        st.colorBindings.put(name, tok);
                        scopeColors.add(name);
                    }
                }
                return;
            }
            if (init != null) {
                scanSubExpr(init, st);
            }
            return;
        }
        if (stmt instanceof IfTree) {
            IfTree it = (IfTree) stmt;
            if (it.getElseStatement() != null) {
                throw new CheckFailure("else branch disallowed in dark stroke method");
            }
            if (!isDarkCondition(it.getCondition(), st.palParam)) {
                throw new CheckFailure("Non-dark if condition disallowed in dark stroke method");
            }
            Set<String> innerD = new HashSet<>();
            Set<String> innerC = new HashSet<>();
            execStmt(it.getThenStatement(), st, ifDepth + 1, innerD, innerC);
            for (String d : innerD) {
                st.drawables.remove(d);
            }
            for (String c : innerC) {
                st.colorBindings.remove(c);
            }
            return;
        }
        if (stmt instanceof ExpressionStatementTree) {
            execExprStmt(((ExpressionStatementTree) stmt).getExpression(), st, ifDepth);
            return;
        }
        throw new CheckFailure("Disallowed control-flow statement kind: " + stmt.getKind());
    }

    private static String verifyDarkStrokeMethod(
            CompilationUnitTree cu,
            String className,
            String methodName,
            String targetTypeSimple,
            String targetTypeQualified,
            Set<String> allowedTokens) {
        checkNoMathShadow(cu);
        ClassTree ct = findUniqueTopLevelClass(cu, className);
        MethodTree mt = findUniqueMethod(
                ct,
                methodName,
                List.of(
                        new String[]{targetTypeSimple, targetTypeQualified},
                        new String[]{"ThemePalette", "org.automatest.chaoscontrol.ThemePalette"}),
                false);
        BlockTree body = mt.getBody();
        if (body == null) {
            throw new CheckFailure("Method has no body: " + className + "." + methodName);
        }
        String targetParam = mt.getParameters().get(0).getName().toString();
        String palParam = mt.getParameters().get(1).getName().toString();
        MethodState st = new MethodState(targetParam, palParam, allowedTokens);
        Set<String> rootD = new HashSet<>();
        Set<String> rootC = new HashSet<>();
        for (StatementTree stmt : body.getStatements()) {
            execStmt(stmt, st, 0, rootD, rootC);
        }
        if (st.attachCount != 1 || st.attachedVar == null || st.attachedToken == null) {
            throw new CheckFailure("Method does not unconditionally attach dark-stroked drawable");
        }
        DrawableState ds = st.drawables.get(st.attachedVar);
        if (ds == null || ds.tainted || !ds.strokeValid) {
            throw new CheckFailure("Attached drawable invalid at method exit");
        }
        return st.attachedToken;
    }

    private static boolean isPrimitiveKind(Tree t, TypeKind expected) {
        return t instanceof PrimitiveTypeTree && ((PrimitiveTypeTree) t).getPrimitiveTypeKind() == expected;
    }

    private static void verifyPaletteStructure(ClassTree ct) {
        Map<String, VariableTree> instanceFields = new HashMap<>();
        MethodTree ctor = null;
        for (Tree member : ct.getMembers()) {
            if (member instanceof VariableTree) {
                VariableTree vt = (VariableTree) member;
                Set<Modifier> mods = vt.getModifiers().getFlags();
                if (!mods.contains(Modifier.STATIC)) {
                    String fName = vt.getName().toString();
                    if (!mods.contains(Modifier.FINAL)) {
                        throw new CheckFailure("ThemePalette field must be final: " + fName);
                    }
                    if (instanceFields.put(fName, vt) != null) {
                        throw new CheckFailure("Duplicate ThemePalette field: " + fName);
                    }
                }
            } else if (member instanceof MethodTree && ((MethodTree) member).getReturnType() == null) {
                if (ctor != null) {
                    throw new CheckFailure("Duplicate ThemePalette constructor");
                }
                ctor = (MethodTree) member;
            }
        }
        if (instanceFields.size() != PALETTE_FIELD_NAMES.length) {
            throw new CheckFailure("ThemePalette must declare exactly " + PALETTE_FIELD_NAMES.length + " final instance fields");
        }
        for (int i = 0; i < PALETTE_FIELD_NAMES.length; i++) {
            String fName = PALETTE_FIELD_NAMES[i];
            VariableTree f = instanceFields.get(fName);
            TypeKind expectKind = (i == 0) ? TypeKind.BOOLEAN : TypeKind.INT;
            if (f == null || !isPrimitiveKind(f.getType(), expectKind)) {
                throw new CheckFailure("ThemePalette field " + fName + " missing or wrong type");
            }
        }
        if (ctor == null || ctor.getBody() == null) {
            throw new CheckFailure("Missing ThemePalette constructor");
        }
        List<? extends VariableTree> params = ctor.getParameters();
        List<? extends StatementTree> stmts = ctor.getBody().getStatements();
        if (params.size() != PALETTE_FIELD_NAMES.length || stmts.size() != PALETTE_FIELD_NAMES.length) {
            throw new CheckFailure("ThemePalette constructor must have " + PALETTE_FIELD_NAMES.length + " params and direct field assignments");
        }
        for (int i = 0; i < PALETTE_FIELD_NAMES.length; i++) {
            String expectedName = PALETTE_FIELD_NAMES[i];
            TypeKind expectKind = (i == 0) ? TypeKind.BOOLEAN : TypeKind.INT;
            VariableTree param = params.get(i);
            String pName = param.getName().toString();
            if (!expectedName.equals(pName) || !isPrimitiveKind(param.getType(), expectKind)) {
                throw new CheckFailure("ThemePalette constructor param " + i + " must be " + expectKind + " " + expectedName);
            }
            StatementTree st = stmts.get(i);
            if (!(st instanceof ExpressionStatementTree)
                    || !(((ExpressionStatementTree) st).getExpression() instanceof AssignmentTree)) {
                throw new CheckFailure("ThemePalette constructor statement " + i + " must be field assignment");
            }
            AssignmentTree at = (AssignmentTree) ((ExpressionStatementTree) st).getExpression();
            ExpressionTree lhs = unwrapParens(at.getVariable());
            ExpressionTree rhs = unwrapParens(at.getExpression());
            boolean lhsOk = lhs instanceof MemberSelectTree
                    && "this".equals(treeName(((MemberSelectTree) lhs).getExpression()))
                    && expectedName.equals(((MemberSelectTree) lhs).getIdentifier().toString());
            boolean rhsOk = rhs instanceof IdentifierTree
                    && expectedName.equals(((IdentifierTree) rhs).getName().toString());
            if (!lhsOk || !rhsOk) {
                throw new CheckFailure("ThemePalette constructor arg " + i + " (" + expectedName + ") must assign verbatim");
            }
        }
    }

    private static void inspectPalette(CompilationUnitTree cu) {
        for (ImportTree imp : cu.getImports()) {
            String qn = imp.getQualifiedIdentifier().toString();
            if (qn.startsWith("android.")) {
                System.out.println("PALETTE_ANDROID_IMPORT:" + sanitizeMsg(qn));
            }
        }
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitCompilationUnit(CompilationUnitTree node, Void p) {
                scan(node.getTypeDecls(), p);
                return null;
            }

            @Override
            public Void visitMemberSelect(MemberSelectTree node, Void p) {
                String root = rootIdent(node);
                if ("android".equals(root)) {
                    String qn = treeName(node);
                    System.out.println("PALETTE_ANDROID_IMPORT:" + sanitizeMsg(qn == null ? "android.*" : qn));
                    return null;
                }
                return super.visitMemberSelect(node, p);
            }
        }.scan(cu, null);
        ClassTree ct = findUniqueTopLevelClass(cu, "ThemePalette");
        verifyPaletteStructure(ct);
        for (String[] spec : new String[][]{{"dark", "true"}, {"light", "false"}}) {
            String fn = spec[0];
            boolean expectDark = Boolean.parseBoolean(spec[1]);
            try {
                MethodTree mt = findUniqueMethod(ct, fn, List.of(), true);
                if (mt.getBody() == null || mt.getBody().getStatements().size() != 1) {
                    throw new CheckFailure(fn + "() must contain a single return statement");
                }
                StatementTree st = mt.getBody().getStatements().get(0);
                if (!(st instanceof ReturnTree)) {
                    throw new CheckFailure(fn + "() must return new ThemePalette(...)");
                }
                ExpressionTree ret = unwrapParens(((ReturnTree) st).getExpression());
                if (!(ret instanceof NewClassTree)) {
                    throw new CheckFailure(fn + "() return expression must be new ThemePalette(...)");
                }
                NewClassTree nc = (NewClassTree) ret;
                if (nc.getClassBody() != null || !"ThemePalette".equals(treeName(nc.getIdentifier()))) {
                    throw new CheckFailure(fn + "() must construct ThemePalette directly");
                }
                List<? extends ExpressionTree> args = nc.getArguments();
                if (args.size() != PALETTE_FIELD_NAMES.length) {
                    throw new CheckFailure(fn + "() expected " + PALETTE_FIELD_NAMES.length + " constructor args, got " + args.size());
                }
                ExpressionTree flag = unwrapParens(args.get(0));
                if (!(flag instanceof LiteralTree)
                        || flag.getKind() != Tree.Kind.BOOLEAN_LITERAL
                        || !Boolean.valueOf(expectDark).equals(((LiteralTree) flag).getValue())) {
                    throw new CheckFailure(fn + "() dark boolean flag must be " + expectDark);
                }
                List<String> tokens = new ArrayList<>(PALETTE_FIELD_NAMES.length - 1);
                for (int i = 1; i < PALETTE_FIELD_NAMES.length; i++) {
                    ExpressionTree tokExpr = unwrapParens(args.get(i));
                    if (!(tokExpr instanceof LiteralTree) || tokExpr.getKind() != Tree.Kind.INT_LITERAL) {
                        throw new CheckFailure(fn + "() arg " + i + " must be an int literal");
                    }
                    int val = ((Number) ((LiteralTree) tokExpr).getValue()).intValue();
                    tokens.add(String.format(Locale.ROOT, "%08X", val));
                }
                System.out.println("PALETTE_" + fn.toUpperCase(Locale.ROOT) + ":" + String.join(",", tokens));
            } catch (CheckFailure cf) {
                System.out.println("PALETTE_ERR:" + sanitizeMsg(cf.getMessage()));
            }
        }
    }

    private static boolean isOpaqueWhiteLiteral(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (e instanceof LiteralTree && e.getKind() == Tree.Kind.INT_LITERAL) {
            return ((Number) ((LiteralTree) e).getValue()).intValue() == 0xFFFFFFFF;
        }
        return false;
    }

    private static boolean isBooleanLiteral(ExpressionTree expr, boolean expected) {
        ExpressionTree e = unwrapParens(expr);
        return e instanceof LiteralTree
                && e.getKind() == Tree.Kind.BOOLEAN_LITERAL
                && Boolean.valueOf(expected).equals(((LiteralTree) e).getValue());
    }

    private static boolean isValidStyleSwitchCall(
            StatementTree stmt, String expectedSwitch, String palVar) {
        if (stmt instanceof IfTree) {
            IfTree it = (IfTree) stmt;
            if (it.getElseStatement() != null) {
                return false;
            }
            ExpressionTree cond = unwrapParens(it.getCondition());
            if (!(cond instanceof BinaryTree)) {
                return false;
            }
            BinaryTree bt = (BinaryTree) cond;
            if (bt.getKind() != Tree.Kind.NOT_EQUAL_TO
                    || !expectedSwitch.equals(treeName(unwrapParens(bt.getLeftOperand())))
                    || unwrapParens(bt.getRightOperand()).getKind() != Tree.Kind.NULL_LITERAL) {
                return false;
            }
            StatementTree thenStmt = it.getThenStatement();
            if (thenStmt instanceof BlockTree) {
                List<? extends StatementTree> inner = ((BlockTree) thenStmt).getStatements();
                return inner.size() == 1 && isValidStyleSwitchCall(inner.get(0), expectedSwitch, palVar);
            }
            return isValidStyleSwitchCall(thenStmt, expectedSwitch, palVar);
        }
        if (!(stmt instanceof ExpressionStatementTree)
                || !(((ExpressionStatementTree) stmt).getExpression() instanceof MethodInvocationTree)) {
            return false;
        }
        MethodInvocationTree mi = (MethodInvocationTree) ((ExpressionStatementTree) stmt).getExpression();
        String sel = treeName(mi.getMethodSelect());
        if (!"styleSwitch".equals(sel) && !"this.styleSwitch".equals(sel)) {
            return false;
        }
        List<? extends ExpressionTree> args = mi.getArguments();
        return args.size() == 2
                && expectedSwitch.equals(treeName(unwrapParens(args.get(0))))
                && palVar.equals(treeName(unwrapParens(args.get(1))));
    }

    private static void verifySwitchStatesArray(ExpressionTree init) {
        ExpressionTree e = unwrapParens(init);
        if (!(e instanceof NewArrayTree)) {
            throw new CheckFailure("styleSwitch states must be an inline int[][] array literal");
        }
        List<? extends ExpressionTree> rows = ((NewArrayTree) e).getInitializers();
        if (rows == null || rows.size() != 3) {
            throw new CheckFailure("styleSwitch states must declare exactly 3 entries (-state_enabled, state_checked, default)");
        }
        List<List<? extends ExpressionTree>> rowElems = new ArrayList<>(3);
        for (ExpressionTree row : rows) {
            ExpressionTree re = unwrapParens(row);
            if (!(re instanceof NewArrayTree) || ((NewArrayTree) re).getInitializers() == null) {
                throw new CheckFailure("styleSwitch state entry must be an inline int[] literal");
            }
            rowElems.add(((NewArrayTree) re).getInitializers());
        }
        if (rowElems.get(0).size() != 1) {
            throw new CheckFailure("styleSwitch states[0] must be {-android.R.attr.state_enabled}");
        }
        ExpressionTree s0 = unwrapParens(rowElems.get(0).get(0));
        if (!(s0 instanceof UnaryTree)
                || s0.getKind() != Tree.Kind.UNARY_MINUS
                || !"android.R.attr.state_enabled".equals(treeName(unwrapParens(((UnaryTree) s0).getExpression())))) {
            throw new CheckFailure("styleSwitch states[0] must be -android.R.attr.state_enabled");
        }
        if (rowElems.get(1).size() != 1
                || !"android.R.attr.state_checked".equals(treeName(unwrapParens(rowElems.get(1).get(0))))) {
            throw new CheckFailure("styleSwitch states[1] must be android.R.attr.state_checked");
        }
        if (!rowElems.get(2).isEmpty()) {
            throw new CheckFailure("styleSwitch states[2] must be default empty {}");
        }
    }

    private static void verifyThumbInsetPaddingOverride(ExpressionTree expr, String coreVar) {
        ExpressionTree e = unwrapParens(expr);
        if (!(e instanceof NewClassTree)) {
            throw new CheckFailure("styleSwitch thumbDrawable must be new InsetDrawable(thumbCore, ...)");
        }
        NewClassTree nc = (NewClassTree) e;
        if (!typeMatches(nc.getIdentifier(), "InsetDrawable", "android.graphics.drawable.InsetDrawable")
                || nc.getArguments().size() != 2
                || !coreVar.equals(treeName(unwrapParens(nc.getArguments().get(0))))
                || nc.getClassBody() == null) {
            throw new CheckFailure("styleSwitch thumbDrawable must wrap " + coreVar + " in InsetDrawable overriding getPadding");
        }
        MethodTree getPad = findUniqueMethod(
                nc.getClassBody(),
                "getPadding",
                Collections.singletonList(new String[]{"Rect", "android.graphics.Rect"}),
                false);
        if (getPad.getBody() == null) {
            throw new CheckFailure("InsetDrawable.getPadding override has no body");
        }
        List<? extends StatementTree> stmts = getPad.getBody().getStatements();
        if (stmts.size() != 2
                || !(stmts.get(0) instanceof ExpressionStatementTree)
                || !(((ExpressionStatementTree) stmts.get(0)).getExpression() instanceof MethodInvocationTree)
                || !(stmts.get(1) instanceof ReturnTree)) {
            throw new CheckFailure("InsetDrawable.getPadding must call padding.setEmpty() and return false");
        }
        String padParam = getPad.getParameters().get(0).getName().toString();
        MethodInvocationTree call = (MethodInvocationTree) ((ExpressionStatementTree) stmts.get(0)).getExpression();
        if (!(padParam + ".setEmpty").equals(treeName(call.getMethodSelect()))
                || !call.getArguments().isEmpty()
                || !isBooleanLiteral(((ReturnTree) stmts.get(1)).getExpression(), false)) {
            throw new CheckFailure("InsetDrawable.getPadding must call " + padParam + ".setEmpty() and return false");
        }
    }

    private static void verifySwitchStyling(CompilationUnitTree cu) {
        ClassTree ct = findUniqueTopLevelClass(cu, "MainActivity");
        MethodTree applyMt = findUniqueMethod(ct, "applyThemeInPlace", List.of(), false);
        if (applyMt.getBody() == null) {
            throw new CheckFailure("MainActivity.applyThemeInPlace has no body");
        }
        String palVar = null;
        Set<String> styledSwitches = new HashSet<>();
        for (StatementTree stmt : applyMt.getBody().getStatements()) {
            if (stmt instanceof VariableTree) {
                VariableTree vt = (VariableTree) stmt;
                if (typeMatches(vt.getType(), "ThemePalette", "org.automatest.chaoscontrol.ThemePalette")
                        && vt.getInitializer() instanceof MethodInvocationTree
                        && "currentPalette".equals(treeName(((MethodInvocationTree) vt.getInitializer()).getMethodSelect()))) {
                    palVar = vt.getName().toString();
                }
                continue;
            }
            if (palVar != null) {
                for (String swName : List.of(
                        "allowMainSwitch", "keepScreenAwakeSwitch", "wakeScreenForSessionSwitch", "pauseSwitch")) {
                    if (isValidStyleSwitchCall(stmt, swName, palVar)) {
                        styledSwitches.add(swName);
                    }
                }
            }
        }
        if (palVar == null) {
            throw new CheckFailure("applyThemeInPlace missing ThemePalette local from currentPalette()");
        }
        for (String swName : List.of(
                "allowMainSwitch", "keepScreenAwakeSwitch", "wakeScreenForSessionSwitch", "pauseSwitch")) {
            if (!styledSwitches.contains(swName)) {
                throw new CheckFailure("applyThemeInPlace missing top-level styleSwitch(" + swName + ", " + palVar + ")");
            }
        }

        MethodTree styleMt = findUniqueMethod(
                ct,
                "styleSwitch",
                List.of(
                        new String[]{"Switch", "android.widget.Switch"},
                        new String[]{"ThemePalette", "org.automatest.chaoscontrol.ThemePalette"}),
                false);
        if (styleMt.getBody() == null) {
            throw new CheckFailure("MainActivity.styleSwitch has no body");
        }
        String swParam = styleMt.getParameters().get(0).getName().toString();
        String statesVar = null;
        Map<String, Set<String>> gradCalls = new HashMap<>();
        String thumbWrapVar = null;
        String thumbCoreVar = null;
        Set<String> swCalls = new HashSet<>();
        String attachedTrack = null;
        String attachedThumb = null;
        for (StatementTree stmt : styleMt.getBody().getStatements()) {
            if (stmt instanceof VariableTree) {
                VariableTree vt = (VariableTree) stmt;
                String vName = vt.getName().toString();
                ExpressionTree init = vt.getInitializer();
                if (init != null && isNewGradientDrawable(init)) {
                    gradCalls.put(vName, new HashSet<>());
                } else if (init != null && "states".equals(vName)) {
                    verifySwitchStatesArray(init);
                    statesVar = vName;
                } else if (init != null && typeMatches(vt.getType(), "Drawable", "android.graphics.drawable.Drawable")) {
                    thumbWrapVar = vName;
                    ExpressionTree unwrapped = unwrapParens(init);
                    if (unwrapped instanceof NewClassTree && !((NewClassTree) unwrapped).getArguments().isEmpty()) {
                        thumbCoreVar = treeName(unwrapParens(((NewClassTree) unwrapped).getArguments().get(0)));
                        if (thumbCoreVar != null) {
                            verifyThumbInsetPaddingOverride(init, thumbCoreVar);
                        }
                    }
                }
                continue;
            }
            if (!(stmt instanceof ExpressionStatementTree)
                    || !(((ExpressionStatementTree) stmt).getExpression() instanceof MethodInvocationTree)) {
                continue;
            }
            MethodInvocationTree mi = (MethodInvocationTree) ((ExpressionStatementTree) stmt).getExpression();
            if (!(mi.getMethodSelect() instanceof MemberSelectTree)) {
                continue;
            }
            MemberSelectTree ms = (MemberSelectTree) mi.getMethodSelect();
            String recv = treeName(unwrapParensAndCasts(ms.getExpression()));
            String method = ms.getIdentifier().toString();
            List<? extends ExpressionTree> args = mi.getArguments();
            if (swParam.equals(recv)) {
                if ("setShowText".equals(method) || "setSplitTrack".equals(method)) {
                    if (args.size() == 1 && isBooleanLiteral(args.get(0), false)) {
                        swCalls.add(method);
                    } else {
                        swCalls.remove(method);
                    }
                } else if ("setSwitchMinWidth".equals(method)) {
                    if (args.size() == 1) swCalls.add(method);
                    else swCalls.remove(method);
                } else if ("setTrackDrawable".equals(method)) {
                    if (args.size() == 1) {
                        attachedTrack = treeName(unwrapParens(args.get(0)));
                        swCalls.add(method);
                    } else {
                        attachedTrack = null;
                        swCalls.remove(method);
                    }
                } else if ("setThumbDrawable".equals(method)) {
                    if (args.size() == 1) {
                        attachedThumb = treeName(unwrapParens(args.get(0)));
                        swCalls.add(method);
                    } else {
                        attachedThumb = null;
                        swCalls.remove(method);
                    }
                } else if ("setTrackTintMode".equals(method) || "setThumbTintMode".equals(method)) {
                    if (args.size() == 1 && "PorterDuff.Mode.SRC_IN".equals(treeName(unwrapParens(args.get(0))))) {
                        swCalls.add(method);
                    } else {
                        swCalls.remove(method);
                    }
                } else if ("setTrackTintList".equals(method) || "setThumbTintList".equals(method)) {
                    boolean validTint = false;
                    if (args.size() == 1 && unwrapParens(args.get(0)) instanceof NewClassTree) {
                        NewClassTree nc = (NewClassTree) unwrapParens(args.get(0));
                        String palParam = styleMt.getParameters().get(1).getName().toString();
                        boolean isTrack = "setTrackTintList".equals(method);
                        String expectOn = isTrack ? "switchTrackChecked" : "switchThumbChecked";
                        String expectOff = isTrack ? "switchTrackUnchecked" : "switchThumbUnchecked";
                        validTint = typeMatches(nc.getIdentifier(), "ColorStateList", "android.content.res.ColorStateList")
                                && nc.getArguments().size() == 2
                                && statesVar != null
                                && statesVar.equals(treeName(unwrapParens(nc.getArguments().get(0))))
                                && isValidSwitchColorArray(nc.getArguments().get(1), palParam, expectOn, expectOff);
                    }
                    if (validTint) swCalls.add(method);
                    else swCalls.remove(method);
                }
            } else if (recv != null && gradCalls.containsKey(recv)) {
                Set<String> ops = gradCalls.get(recv);
                if ("setShape".equals(method)) {
                    ops.remove("RECTANGLE");
                    ops.remove("OVAL");
                    if (args.size() == 1) {
                        String shapeName = treeName(unwrapParens(args.get(0)));
                        if ("GradientDrawable.RECTANGLE".equals(shapeName)) {
                            ops.add("RECTANGLE");
                        } else if ("GradientDrawable.OVAL".equals(shapeName)) {
                            ops.add("OVAL");
                        }
                    }
                } else if ("setColor".equals(method)) {
                    if (args.size() == 1 && isOpaqueWhiteLiteral(args.get(0))) {
                        ops.add("WHITE");
                    } else {
                        ops.remove("WHITE");
                    }
                } else if ("setCornerRadius".equals(method)) {
                    if (args.size() == 1) ops.add("RADIUS");
                    else ops.remove("RADIUS");
                } else if ("setSize".equals(method)) {
                    if (args.size() == 2) ops.add("SIZE");
                    else ops.remove("SIZE");
                }
            }
        }
        if (statesVar == null) {
            throw new CheckFailure("styleSwitch missing validated states int[][] array");
        }
        for (String reqCall : List.of(
                "setShowText", "setSplitTrack", "setSwitchMinWidth",
                "setTrackDrawable", "setTrackTintMode", "setTrackTintList",
                "setThumbDrawable", "setThumbTintMode", "setThumbTintList")) {
            if (!swCalls.contains(reqCall)) {
                throw new CheckFailure("styleSwitch missing required call " + swParam + "." + reqCall + "()");
            }
        }
        if (attachedTrack == null || !gradCalls.containsKey(attachedTrack)
                || !gradCalls.get(attachedTrack).containsAll(Set.of("RECTANGLE", "WHITE", "RADIUS", "SIZE"))) {
            throw new CheckFailure("styleSwitch trackDrawable must be opaque white RECTANGLE GradientDrawable with cornerRadius and size");
        }
        if (attachedThumb == null || !attachedThumb.equals(thumbWrapVar)
                || thumbCoreVar == null || !gradCalls.containsKey(thumbCoreVar)
                || !gradCalls.get(thumbCoreVar).containsAll(Set.of("OVAL", "WHITE", "SIZE"))) {
            throw new CheckFailure("styleSwitch thumbDrawable must wrap opaque white OVAL GradientDrawable with size in InsetDrawable");
        }
        int[] switchCount = new int[1];
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitNewClass(NewClassTree node, Void p) {
                if (typeMatches(node.getIdentifier(), "Switch", "android.widget.Switch")) {
                    switchCount[0]++;
                }
                return super.visitNewClass(node, p);
            }
        }.scan(ct, null);
        if (switchCount[0] != 4) {
            throw new CheckFailure("Expected exactly 4 Switch instances in MainActivity, found " + switchCount[0]);
        }
        verifyWithAlphaHelper(ct);
        String palParam = styleMt.getParameters().get(1).getName().toString();
        Set<String> styleMutated = collectMutatedVars(styleMt.getBody());
        if (styleMutated.contains(statesVar) || styleMutated.contains(palParam)) {
            throw new CheckFailure("styleSwitch must not mutate states or palette parameter");
        }
    }

    private static void verifyWithAlphaHelper(ClassTree ct) {
        MethodTree wa = null;
        for (Tree member : ct.getMembers()) {
            if (!(member instanceof MethodTree)) continue;
            MethodTree mt = (MethodTree) member;
            if (!"withAlpha".equals(mt.getName().toString())
                    || !mt.getModifiers().getFlags().contains(Modifier.STATIC)
                    || mt.getParameters().size() != 2) continue;
            if (isIntType(mt.getParameters().get(0).getType())
                    && isIntType(mt.getParameters().get(1).getType())) {
                if (wa != null) throw new CheckFailure("Duplicate MainActivity.withAlpha");
                wa = mt;
            }
        }
        if (wa == null || wa.getBody() == null || wa.getBody().getStatements().size() != 1
                || !(wa.getBody().getStatements().get(0) instanceof ReturnTree)) {
            throw new CheckFailure("MainActivity.withAlpha must return (argb & 0x00FFFFFF) | ((alpha & 0xFF) << 24)");
        }
        String aParam = wa.getParameters().get(0).getName().toString();
        String alParam = wa.getParameters().get(1).getName().toString();
        ExpressionTree ret = unwrapParens(((ReturnTree) wa.getBody().getStatements().get(0)).getExpression());
        boolean ok = false;
        if (ret instanceof BinaryTree && ret.getKind() == Tree.Kind.OR) {
            BinaryTree or = (BinaryTree) ret;
            ExpressionTree left = unwrapParens(or.getLeftOperand());
            ExpressionTree right = unwrapParens(or.getRightOperand());
            if (left instanceof BinaryTree && left.getKind() == Tree.Kind.AND
                    && right instanceof BinaryTree && right.getKind() == Tree.Kind.LEFT_SHIFT) {
                BinaryTree rgbMask = (BinaryTree) left;
                BinaryTree sh = (BinaryTree) right;
                ExpressionTree shL = unwrapParens(sh.getLeftOperand());
                if (shL instanceof BinaryTree && shL.getKind() == Tree.Kind.AND) {
                    BinaryTree aMask = (BinaryTree) shL;
                    ok = aParam.equals(treeName(unwrapParens(rgbMask.getLeftOperand())))
                            && Double.valueOf(0x00FFFFFF).equals(numericLiteralValue(rgbMask.getRightOperand()))
                            && alParam.equals(treeName(unwrapParens(aMask.getLeftOperand())))
                            && Double.valueOf(0xFF).equals(numericLiteralValue(aMask.getRightOperand()))
                            && Double.valueOf(24).equals(numericLiteralValue(sh.getRightOperand()));
                }
            }
        }
        if (!ok) {
            throw new CheckFailure("MainActivity.withAlpha body mismatch: " + ret);
        }
    }

    private static Set<String> collectMutatedVars(Tree subtree) {
        Set<String> mutated = new HashSet<>();
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitAssignment(AssignmentTree node, Void p) {
                String lhs = rootIdent(node.getVariable());
                if (lhs != null) mutated.add(lhs);
                return super.visitAssignment(node, p);
            }

            @Override
            public Void visitCompoundAssignment(CompoundAssignmentTree node, Void p) {
                String lhs = rootIdent(node.getVariable());
                if (lhs != null) mutated.add(lhs);
                return super.visitCompoundAssignment(node, p);
            }

            @Override
            public Void visitUnary(UnaryTree node, Void p) {
                if (isIncOrDec(node.getKind())) {
                    String lhs = rootIdent(node.getExpression());
                    if (lhs != null) mutated.add(lhs);
                }
                return super.visitUnary(node, p);
            }
        }.scan(subtree, null);
        return mutated;
    }

    private static boolean isValidSwitchColorArray(
            ExpressionTree expr, String palParam, String expectOn, String expectOff) {
        ExpressionTree e = unwrapParens(expr);
        if (!(e instanceof NewArrayTree)) {
            return false;
        }
        List<? extends ExpressionTree> elems = ((NewArrayTree) e).getInitializers();
        if (elems == null || elems.size() != 3) {
            return false;
        }
        String onRef = palParam + "." + expectOn;
        String offRef = palParam + "." + expectOff;
        if (!onRef.equals(treeName(unwrapParens(elems.get(1))))
                || !offRef.equals(treeName(unwrapParens(elems.get(2))))) {
            return false;
        }
        ExpressionTree disabled = unwrapParens(elems.get(0));
        if (!(disabled instanceof MethodInvocationTree)) {
            return false;
        }
        MethodInvocationTree mi = (MethodInvocationTree) disabled;
        String sel = treeName(mi.getMethodSelect());
        if (!"withAlpha".equals(sel) && !"MainActivity.withAlpha".equals(sel)) {
            return false;
        }
        List<? extends ExpressionTree> wArgs = mi.getArguments();
        if (wArgs.size() != 2 || !offRef.equals(treeName(unwrapParens(wArgs.get(0))))) {
            return false;
        }
        Double alpha = numericLiteralValue(wArgs.get(1));
        return alpha != null && alpha >= 0x33 && alpha <= 0xFF;
    }

    private static Double numericLiteralValue(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (e instanceof LiteralTree) {
            Tree.Kind k = e.getKind();
            if (k == Tree.Kind.INT_LITERAL
                    || k == Tree.Kind.LONG_LITERAL
                    || k == Tree.Kind.FLOAT_LITERAL
                    || k == Tree.Kind.DOUBLE_LITERAL) {
                Object v = ((LiteralTree) e).getValue();
                if (v instanceof Number) {
                    double d = ((Number) v).doubleValue();
                    return Double.isFinite(d) ? d : null;
                }
            }
        }
        return null;
    }

    private static boolean isAllowedChromeSp(double v) {
        return v == 14.0 || v == 12.5 || v == 11.0;
    }

    private static String stringLiteralValue(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (e instanceof LiteralTree && e.getKind() == Tree.Kind.STRING_LITERAL) {
            Object v = ((LiteralTree) e).getValue();
            return v instanceof String ? (String) v : null;
        }
        return null;
    }

    private static boolean isDensityScaledAllowedSp(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        Double direct = numericLiteralValue(e);
        if (direct != null) {
            return isAllowedChromeSp(direct);
        }
        if (e instanceof BinaryTree && e.getKind() == Tree.Kind.MULTIPLY) {
            BinaryTree bt = (BinaryTree) e;
            Double lhs = numericLiteralValue(bt.getLeftOperand());
            String rhs = treeName(unwrapParens(bt.getRightOperand()));
            if (lhs != null && isAllowedChromeSp(lhs) && "density".equals(rhs)) {
                return true;
            }
            Double rhsNum = numericLiteralValue(bt.getRightOperand());
            String lhsName = treeName(unwrapParens(bt.getLeftOperand()));
            return rhsNum != null && isAllowedChromeSp(rhsNum) && "density".equals(lhsName);
        }
        return false;
    }

    private static boolean isMakeTextDef(MethodTree mt) {
        if (!"makeText".equals(mt.getName().toString()) || mt.getParameters().size() != 4) {
            return false;
        }
        List<? extends VariableTree> ps = mt.getParameters();
        return typeMatches(ps.get(0).getType(), "String", "java.lang.String")
                && ps.get(1).getType() instanceof PrimitiveTypeTree
                && ((PrimitiveTypeTree) ps.get(1).getType()).getPrimitiveTypeKind() == TypeKind.FLOAT
                && ps.get(2).getType() instanceof PrimitiveTypeTree
                && ((PrimitiveTypeTree) ps.get(2).getType()).getPrimitiveTypeKind() == TypeKind.BOOLEAN
                && ps.get(3).getType() instanceof PrimitiveTypeTree
                && ((PrimitiveTypeTree) ps.get(3).getType()).getPrimitiveTypeKind() == TypeKind.BOOLEAN;
    }

    private static void verifyTypographyScale(
            CompilationUnitTree cu, String className, boolean allowDisplayTitle, int minMakeText, int minSetTextSize) {
        for (ImportTree imp : cu.getImports()) {
            if (imp.isStatic() && imp.getQualifiedIdentifier().toString().endsWith(".makeText")) {
                throw new CheckFailure(className + " static import of makeText disallowed");
            }
        }
        ClassTree ct = findUniqueTopLevelClass(cu, className);
        int[] counts = new int[2]; // [makeText, setTextSize]
        new TreeScanner<Void, Void>() {
            private MethodTree curMethod;
            private Set<String> curMutated = Set.of();

            @Override
            public Void visitMethod(MethodTree node, Void p) {
                MethodTree prev = curMethod;
                Set<String> prevMut = curMutated;
                curMethod = node;
                curMutated = node.getBody() == null ? Set.of() : collectMutatedVars(node.getBody());
                if (!allowDisplayTitle && node.getParameters().stream().anyMatch(v -> "density".equals(v.getName().toString()))) {
                    throw new CheckFailure(className + " parameter shadowing density disallowed");
                }
                try {
                    return super.visitMethod(node, p);
                } finally {
                    curMethod = prev;
                    curMutated = prevMut;
                }
            }

            @Override
            public Void visitVariable(VariableTree node, Void p) {
                if (!allowDisplayTitle
                        && (!"ChaosGuideOverlayManager".equals(className) || curMethod != null)
                        && "density".equals(node.getName().toString())) {
                    throw new CheckFailure(className + " variable shadowing density disallowed");
                }
                return super.visitVariable(node, p);
            }

            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
                ExpressionTree sel = node.getMethodSelect();
                String methodName = null;
                boolean isToastMakeText = false;
                if (sel instanceof IdentifierTree) {
                    methodName = ((IdentifierTree) sel).getName().toString();
                } else if (sel instanceof MemberSelectTree) {
                    MemberSelectTree ms = (MemberSelectTree) sel;
                    methodName = ms.getIdentifier().toString();
                    String recv = treeName(unwrapParens(ms.getExpression()));
                    isToastMakeText = ("Toast".equals(recv) || "android.widget.Toast".equals(recv))
                            && node.getArguments().size() == 3;
                }
                List<? extends ExpressionTree> args = node.getArguments();
                if ("setTextSize".equals(methodName)) {
                    counts[1]++;
                    if (args.size() == 1) {
                        if (!isDensityScaledAllowedSp(args.get(0))) {
                            throw new CheckFailure(
                                    className + " off-scale setTextSize(" + args.get(0) + "); allowed: 14, 12.5, 11");
                        }
                    } else if (args.size() == 2) {
                        String unit = treeName(unwrapParens(args.get(0)));
                        if (!"TypedValue.COMPLEX_UNIT_SP".equals(unit)
                                && !"android.util.TypedValue.COMPLEX_UNIT_SP".equals(unit)) {
                            throw new CheckFailure(
                                    className + " setTextSize must use TypedValue.COMPLEX_UNIT_SP, got " + unit);
                        }
                        String spParam = (allowDisplayTitle && curMethod != null && isMakeTextDef(curMethod))
                                ? curMethod.getParameters().get(1).getName().toString()
                                : null;
                        boolean inMakeTextDef = spParam != null
                                && !curMutated.contains(spParam)
                                && spParam.equals(treeName(unwrapParens(args.get(1))));
                        if (!inMakeTextDef) {
                            Double sz = numericLiteralValue(args.get(1));
                            if (sz == null || !isAllowedChromeSp(sz)) {
                                throw new CheckFailure(
                                        className + " off-scale setTextSize(SP, " + args.get(1) + "); allowed: 14, 12.5, 11");
                            }
                        }
                    } else {
                        throw new CheckFailure(className + " unexpected setTextSize arg count: " + args.size());
                    }
                } else if ("makeText".equals(methodName) && !isToastMakeText) {
                    counts[0]++;
                    if (args.size() != 4) {
                        throw new CheckFailure(className + " unexpected makeText arg count: " + args.size());
                    }
                    Double sz = numericLiteralValue(args.get(1));
                    if (sz == null) {
                        throw new CheckFailure(className + " makeText size must be a numeric literal: " + args.get(1));
                    }
                    boolean isDisplayTitle = allowDisplayTitle
                            && sz == 24.0
                            && "Chaos Control".equals(stringLiteralValue(args.get(0)));
                    if (!isDisplayTitle && !isAllowedChromeSp(sz)) {
                        throw new CheckFailure(
                                className + " off-scale makeText size " + sz + " (allowed: 14, 12.5, 11)");
                    }
                }
                return super.visitMethodInvocation(node, p);
            }
        }.scan(ct, null);
        if (counts[0] < minMakeText) {
            throw new CheckFailure(className + " expected >=" + minMakeText + " makeText() calls, found " + counts[0]);
        }
        if (counts[1] < minSetTextSize) {
            throw new CheckFailure(className + " expected >=" + minSetTextSize + " setTextSize() calls, found " + counts[1]);
        }
    }

    private static boolean isNeutralBorderExpr(
            ExpressionTree expr, Set<String> palVars, Set<String> hairlineVars, boolean hairlineOnly) {
        ExpressionTree e = unwrapParens(expr);
        String name = treeName(e);
        if (name != null) {
            if (hairlineVars.contains(name)) {
                return true;
            }
            if (!hairlineOnly) {
                for (String pv : palVars) {
                    if ((pv + ".border").equals(name) || (pv + ".btnSecondaryStroke").equals(name)) {
                        return true;
                    }
                }
            }
        }
        if (e instanceof MethodInvocationTree) {
            MethodInvocationTree mi = (MethodInvocationTree) e;
            String sel = treeName(mi.getMethodSelect());
            if (("hairlineBorder".equals(sel) || "MainActivity.hairlineBorder".equals(sel))
                    && mi.getArguments().size() == 1) {
                String arg = treeName(unwrapParens(mi.getArguments().get(0)));
                return arg != null && palVars.contains(arg);
            }
        }
        return false;
    }

    private static boolean isHairlineBorderCall(ExpressionTree expr, Set<String> palVars) {
        ExpressionTree e = unwrapParens(expr);
        if (!(e instanceof MethodInvocationTree)) {
            return false;
        }
        MethodInvocationTree mi = (MethodInvocationTree) e;
        String sel = treeName(mi.getMethodSelect());
        if (!"hairlineBorder".equals(sel) && !"MainActivity.hairlineBorder".equals(sel)) {
            return false;
        }
        if (mi.getArguments().size() != 1) {
            return false;
        }
        String arg = treeName(unwrapParens(mi.getArguments().get(0)));
        return arg != null && palVars.contains(arg);
    }

    private static void verifyNeutralFraming(CompilationUnitTree cu, String className, boolean requireHairlines) {
        ClassTree ct = findUniqueTopLevelClass(cu, className);
        if (requireHairlines) {
            Integer darkHairline = null;
            Integer lightHairline = null;
            for (Tree member : ct.getMembers()) {
                if (member instanceof VariableTree) {
                    VariableTree vt = (VariableTree) member;
                    Set<Modifier> mods = vt.getModifiers().getFlags();
                    if (mods.contains(Modifier.STATIC) && mods.contains(Modifier.FINAL) && isIntType(vt.getType())) {
                        String n = vt.getName().toString();
                        ExpressionTree init = unwrapParens(vt.getInitializer());
                        if (init instanceof LiteralTree && init.getKind() == Tree.Kind.INT_LITERAL) {
                            int val = ((Number) ((LiteralTree) init).getValue()).intValue();
                            if ("DARK_HAIRLINE_BORDER".equals(n)) darkHairline = val;
                            if ("LIGHT_HAIRLINE_BORDER".equals(n)) lightHairline = val;
                        }
                    }
                }
            }
            if (!Integer.valueOf(0xFF293548).equals(darkHairline)
                    || !Integer.valueOf(0xFFCBD5E1).equals(lightHairline)) {
                throw new CheckFailure(
                        className + " must define DARK_HAIRLINE_BORDER=0xFF293548 and LIGHT_HAIRLINE_BORDER=0xFFCBD5E1");
            }
            MethodTree hb = findUniqueMethod(
                    ct,
                    "hairlineBorder",
                    Collections.singletonList(new String[]{"ThemePalette", "org.automatest.chaoscontrol.ThemePalette"}),
                    true);
            if (hb.getBody() == null || hb.getBody().getStatements().size() != 1
                    || !(hb.getBody().getStatements().get(0) instanceof ReturnTree)) {
                throw new CheckFailure(className + ".hairlineBorder() must return p.dark ? DARK_HAIRLINE_BORDER : LIGHT_HAIRLINE_BORDER");
            }
            String pp = hb.getParameters().get(0).getName().toString();
            ExpressionTree ret = unwrapParens(((ReturnTree) hb.getBody().getStatements().get(0)).getExpression());
            if (!(ret instanceof ConditionalExpressionTree)) {
                throw new CheckFailure(className + ".hairlineBorder() must branch on " + pp + ".dark");
            }
            ConditionalExpressionTree ce = (ConditionalExpressionTree) ret;
            if (!isDarkFlagExpr(ce.getCondition(), pp)
                    || !"DARK_HAIRLINE_BORDER".equals(treeName(unwrapParens(ce.getTrueExpression())))
                    || !"LIGHT_HAIRLINE_BORDER".equals(treeName(unwrapParens(ce.getFalseExpression())))) {
                throw new CheckFailure(className + ".hairlineBorder() must return DARK_HAIRLINE_BORDER / LIGHT_HAIRLINE_BORDER");
            }
        }
        int[] strokeCounts = new int[2]; // [total, applyThemeInPlace]
        MethodTree applyThemeMt = requireHairlines
                ? findUniqueMethod(ct, "applyThemeInPlace", List.of(), false)
                : null;
        Set<String> classMutated = collectMutatedVars(ct);
        new TreeScanner<Void, Void>() {
            private boolean isApplyTheme;
            private Set<String> palVars = new HashSet<>();
            private Set<String> hairlineVars = new HashSet<>();

            @Override
            public Void visitMethod(MethodTree node, Void p) {
                boolean prevApply = isApplyTheme;
                Set<String> prevPal = new HashSet<>(palVars);
                Set<String> prevHair = new HashSet<>(hairlineVars);
                isApplyTheme = (node == applyThemeMt);
                palVars = new HashSet<>();
                hairlineVars = new HashSet<>();
                for (VariableTree param : node.getParameters()) {
                    String pn = param.getName().toString();
                    if (typeMatches(param.getType(), "ThemePalette", "org.automatest.chaoscontrol.ThemePalette")
                            && !classMutated.contains(pn)) {
                        palVars.add(pn);
                    }
                }
                try {
                    return super.visitMethod(node, p);
                } finally {
                    isApplyTheme = prevApply;
                    palVars = prevPal;
                    hairlineVars = prevHair;
                }
            }

            @Override
            public Void visitBlock(BlockTree node, Void p) {
                Set<String> prevPal = new HashSet<>(palVars);
                Set<String> prevHair = new HashSet<>(hairlineVars);
                try {
                    return super.visitBlock(node, p);
                } finally {
                    palVars = prevPal;
                    hairlineVars = prevHair;
                }
            }

            @Override
            public Void visitVariable(VariableTree node, Void p) {
                String n = node.getName().toString();
                ExpressionTree init = node.getInitializer();
                if (typeMatches(node.getType(), "ThemePalette", "org.automatest.chaoscontrol.ThemePalette")) {
                    boolean initOk = !classMutated.contains(n);
                    if (isApplyTheme) {
                        initOk = initOk && init != null
                                && unwrapParens(init) instanceof MethodInvocationTree
                                && "currentPalette".equals(treeName(((MethodInvocationTree) unwrapParens(init)).getMethodSelect()));
                    }
                    if (initOk) palVars.add(n);
                    else palVars.remove(n);
                    hairlineVars.remove(n);
                } else if (isIntType(node.getType()) && init != null
                        && !classMutated.contains(n)
                        && isHairlineBorderCall(init, palVars)) {
                    hairlineVars.add(n);
                } else {
                    hairlineVars.remove(n);
                    palVars.remove(n);
                }
                return super.visitVariable(node, p);
            }

            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
                ExpressionTree sel = node.getMethodSelect();
                String mName = sel instanceof IdentifierTree
                        ? ((IdentifierTree) sel).getName().toString()
                        : (sel instanceof MemberSelectTree ? ((MemberSelectTree) sel).getIdentifier().toString() : null);
                if ("setStroke".equals(mName)) {
                    strokeCounts[0]++;
                    if (isApplyTheme) strokeCounts[1]++;
                    List<? extends ExpressionTree> args = node.getArguments();
                    if (args.size() != 2) {
                        throw new CheckFailure(className + " unexpected setStroke arg count");
                    }
                    Double rawW = numericLiteralValue(args.get(0));
                    Double dpW = minTouchDpArg(args.get(0), "dp", 0);
                    if ((rawW != null && rawW <= 0.0) || (dpW != null && dpW <= 0.0)) {
                        throw new CheckFailure(className + " non-positive setStroke width: " + args.get(0));
                    }
                    if (!isNeutralBorderExpr(args.get(1), palVars, hairlineVars, isApplyTheme)) {
                        throw new CheckFailure(className + " non-neutral setStroke color: " + args.get(1));
                    }
                }
                return super.visitMethodInvocation(node, p);
            }
        }.scan(ct, null);
        if (strokeCounts[0] < 1) {
            throw new CheckFailure(className + " expected >=1 validated setStroke call");
        }
        if (requireHairlines && strokeCounts[1] < 1) {
            throw new CheckFailure(className + ".applyThemeInPlace expected >=1 hairline setStroke call");
        }
    }

    private static boolean containsMethodCall(Tree subtree, String targetName) {
        boolean[] found = new boolean[1];
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
                ExpressionTree sel = node.getMethodSelect();
                if (sel instanceof IdentifierTree && targetName.equals(((IdentifierTree) sel).getName().toString())) {
                    found[0] = true;
                } else if (sel instanceof MemberSelectTree
                        && targetName.equals(((MemberSelectTree) sel).getIdentifier().toString())) {
                    found[0] = true;
                }
                return super.visitMethodInvocation(node, p);
            }
        }.scan(subtree, null);
        return found[0];
    }

    private static Double minTouchDpArg(ExpressionTree expr, String helperName, int argIndex) {
        ExpressionTree e = unwrapParens(expr);
        if (e instanceof MethodInvocationTree) {
            MethodInvocationTree mi = (MethodInvocationTree) e;
            String sel = treeName(mi.getMethodSelect());
            if (helperName.equals(sel) && mi.getArguments().size() > argIndex) {
                return numericLiteralValue(mi.getArguments().get(argIndex));
            }
        }
        return null;
    }

    private static void verifyGuideDismissControl(CompilationUnitTree cu) {
        ClassTree ct = findUniqueTopLevelClass(cu, "ChaosGuideOverlayManager");
        MethodTree mt = findUniqueMethod(
                ct,
                "ensureWindowsAttached",
                List.of(
                        new String[]{"List", "java.util.List"},
                        new String[]{"String", "java.lang.String"}),
                false);
        if (mt.getBody() == null) {
            throw new CheckFailure("ChaosGuideOverlayManager.ensureWindowsAttached has no body");
        }
        BlockTree stopPillBlock = null;
        for (StatementTree stmt : mt.getBody().getStatements()) {
            if (stmt instanceof IfTree) {
                IfTree it = (IfTree) stmt;
                ExpressionTree cond = unwrapParens(it.getCondition());
                if (cond instanceof BinaryTree && cond.getKind() == Tree.Kind.EQUAL_TO
                        && "stopPillView".equals(treeName(unwrapParens(((BinaryTree) cond).getLeftOperand())))
                        && unwrapParens(((BinaryTree) cond).getRightOperand()).getKind() == Tree.Kind.NULL_LITERAL
                        && it.getElseStatement() == null
                        && it.getThenStatement() instanceof BlockTree) {
                    stopPillBlock = (BlockTree) it.getThenStatement();
                }
            }
        }
        if (stopPillBlock == null) {
            throw new CheckFailure("ChaosGuideOverlayManager.ensureWindowsAttached missing if (stopPillView == null) block");
        }
        Set<String> mutated = collectMutatedVars(stopPillBlock);
        Set<String> minTouchVars = new HashSet<>();
        boolean[] checks = new boolean[8]; // [text, cd, click, minH, minimumH, minW, minimumW, addView]
        for (StatementTree stmt : stopPillBlock.getStatements()) {
            if (stmt instanceof IfTree || stmt instanceof SwitchTree || stmt instanceof WhileLoopTree
                    || stmt instanceof ForLoopTree || stmt instanceof TryTree) {
                throw new CheckFailure("ChaosGuideOverlayManager stop pill block must not conditionally wrap setup");
            }
            if (stmt instanceof VariableTree) {
                VariableTree vt = (VariableTree) stmt;
                String vn = vt.getName().toString();
                if (isIntType(vt.getType()) && vt.getInitializer() != null && !mutated.contains(vn)) {
                    Double dpVal = minTouchDpArg(vt.getInitializer(), "dpPx", 1);
                    if (dpVal != null && dpVal >= 40.0) {
                        minTouchVars.add(vn);
                    }
                }
                continue;
            }
            if (!(stmt instanceof ExpressionStatementTree)
                    || !(((ExpressionStatementTree) stmt).getExpression() instanceof MethodInvocationTree)) {
                continue;
            }
            MethodInvocationTree node = (MethodInvocationTree) ((ExpressionStatementTree) stmt).getExpression();
            if (!(node.getMethodSelect() instanceof MemberSelectTree)) {
                continue;
            }
            MemberSelectTree ms = (MemberSelectTree) node.getMethodSelect();
            String recv = treeName(unwrapParensAndCasts(ms.getExpression()));
            String mName = ms.getIdentifier().toString();
            List<? extends ExpressionTree> args = node.getArguments();
            if ("wm".equals(recv) && "addView".equals(mName) && args.size() == 2
                    && "pill".equals(treeName(unwrapParens(args.get(0))))) {
                checks[7] = true;
            } else if ("pill".equals(recv)) {
                if ("setText".equals(mName)) {
                    String txt = args.size() == 1 ? stringLiteralValue(args.get(0)) : null;
                    checks[0] = txt != null && txt.startsWith("\u2715");
                } else if ("setContentDescription".equals(mName)) {
                    String cd = args.size() == 1 ? stringLiteralValue(args.get(0)) : null;
                    checks[1] = cd != null && !cd.trim().isEmpty();
                } else if ("setOnClickListener".equals(mName) && args.size() == 1) {
                    checks[2] = hasUnconditionalLocalCall(args.get(0), "detachWindowsOnMain", "ChaosGuideOverlayManager");
                } else if ("setMinHeight".equals(mName) || "setMinimumHeight".equals(mName)
                        || "setMinWidth".equals(mName) || "setMinimumWidth".equals(mName)) {
                    boolean ok = false;
                    if (args.size() == 1) {
                        String argName = treeName(unwrapParens(args.get(0)));
                        Double dpVal = minTouchDpArg(args.get(0), "dpPx", 1);
                        ok = (argName != null && minTouchVars.contains(argName))
                                || (dpVal != null && dpVal >= 40.0);
                    }
                    if ("setMinHeight".equals(mName)) checks[3] = ok;
                    else if ("setMinimumHeight".equals(mName)) checks[4] = ok;
                    else if ("setMinWidth".equals(mName)) checks[5] = ok;
                    else checks[6] = ok;
                }
            }
        }
        String[] labels = {"✕ text", "contentDescription", "unconditional detachWindowsOnMain click", "minHeight>=40dp", "minimumHeight>=40dp", "minWidth>=40dp", "minimumWidth>=40dp", "wm.addView(pill)"};
        for (int i = 0; i < checks.length; i++) {
            if (!checks[i]) {
                throw new CheckFailure("ChaosGuideOverlayManager stop pill missing " + labels[i]);
            }
        }
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
                if (node.getMethodSelect() instanceof MemberSelectTree) {
                    MemberSelectTree ms = (MemberSelectTree) node.getMethodSelect();
                    String recv = treeName(unwrapParensAndCasts(ms.getExpression()));
                    if (("stopPillView".equals(recv) || "pill".equals(recv))
                            && "setOnClickListener".equals(ms.getIdentifier().toString())
                            && node.getArguments().size() == 1
                            && unwrapParensAndCasts(node.getArguments().get(0)).getKind() == Tree.Kind.NULL_LITERAL) {
                        throw new CheckFailure("ChaosGuideOverlayManager must not clear stop pill click listener");
                    }
                }
                return super.visitMethodInvocation(node, p);
            }
        }.scan(mt.getBody(), null);
    }

    private static boolean hasUnconditionalLocalCall(Tree listenerArg, String methodName, String ownerClass) {
        if (!(listenerArg instanceof LambdaExpressionTree)) {
            return false;
        }
        Tree body = ((LambdaExpressionTree) listenerArg).getBody();
        List<? extends StatementTree> stmts = body instanceof BlockTree
                ? ((BlockTree) body).getStatements()
                : (body instanceof ExpressionTree ? List.of() : List.of());
        if (body instanceof ExpressionTree) {
            return isLocalMethodCall((ExpressionTree) body, methodName, ownerClass);
        }
        for (StatementTree st : stmts) {
            if (st instanceof ExpressionStatementTree
                    && isLocalMethodCall(((ExpressionStatementTree) st).getExpression(), methodName, ownerClass)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isLocalMethodCall(ExpressionTree expr, String methodName, String ownerClass) {
        ExpressionTree e = unwrapParens(expr);
        if (!(e instanceof MethodInvocationTree)) {
            return false;
        }
        ExpressionTree sel = ((MethodInvocationTree) e).getMethodSelect();
        if (sel instanceof IdentifierTree) {
            return methodName.equals(((IdentifierTree) sel).getName().toString());
        }
        if (sel instanceof MemberSelectTree) {
            MemberSelectTree ms = (MemberSelectTree) sel;
            String recv = treeName(unwrapParens(ms.getExpression()));
            return methodName.equals(ms.getIdentifier().toString())
                    && ("this".equals(recv) || (ownerClass + ".this").equals(recv));
        }
        return false;
    }

    private static boolean hasUnconditionalReceiverRun(Tree listenerArg, String recvName) {
        if (!(listenerArg instanceof LambdaExpressionTree)) {
            return false;
        }
        Tree body = ((LambdaExpressionTree) listenerArg).getBody();
        if (body instanceof ExpressionTree) {
            return isReceiverCallExpr((ExpressionTree) body, recvName, "run");
        }
        if (!(body instanceof BlockTree)) {
            return false;
        }
        for (StatementTree st : ((BlockTree) body).getStatements()) {
            if (st instanceof ExpressionStatementTree
                    && isReceiverCallExpr(((ExpressionStatementTree) st).getExpression(), recvName, "run")) {
                return true;
            }
            if (st instanceof IfTree) {
                IfTree it = (IfTree) st;
                if (isNullCheckOn(it.getCondition(), recvName)) {
                    StatementTree ts = it.getThenStatement();
                    if (ts instanceof ExpressionStatementTree
                            && isReceiverCallExpr(((ExpressionStatementTree) ts).getExpression(), recvName, "run")) {
                        return true;
                    }
                    if (ts instanceof BlockTree) {
                        for (StatementTree inner : ((BlockTree) ts).getStatements()) {
                            if (inner instanceof ExpressionStatementTree
                                    && isReceiverCallExpr(((ExpressionStatementTree) inner).getExpression(), recvName, "run")) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        return false;
    }

    private static boolean isNullCheckOn(ExpressionTree cond, String targetExpr) {
        ExpressionTree c = unwrapParens(cond);
        if (!(c instanceof BinaryTree) || c.getKind() != Tree.Kind.NOT_EQUAL_TO) {
            return false;
        }
        BinaryTree bt = (BinaryTree) c;
        String lhs = bt.getLeftOperand().toString().replaceAll("\\s+", "");
        return targetExpr.equals(lhs) && unwrapParens(bt.getRightOperand()).getKind() == Tree.Kind.NULL_LITERAL;
    }

    private static boolean isReceiverCallExpr(ExpressionTree expr, String recvName, String methodName) {
        ExpressionTree e = unwrapParens(expr);
        if (!(e instanceof MethodInvocationTree)) {
            return false;
        }
        MethodInvocationTree mi = (MethodInvocationTree) e;
        if (!(mi.getMethodSelect() instanceof MemberSelectTree)) {
            return false;
        }
        MemberSelectTree ms = (MemberSelectTree) mi.getMethodSelect();
        return recvName.equals(treeName(unwrapParens(ms.getExpression())))
                && methodName.equals(ms.getIdentifier().toString());
    }

    private static boolean lambdaCallsDismiss(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (!(e instanceof LambdaExpressionTree)) {
            return false;
        }
        Tree body = ((LambdaExpressionTree) e).getBody();
        if (body instanceof ExpressionTree) {
            return isDismissCall((ExpressionTree) body);
        }
        if (!(body instanceof BlockTree)) {
            return false;
        }
        for (StatementTree st : ((BlockTree) body).getStatements()) {
            if (st instanceof ExpressionStatementTree && isDismissCall(((ExpressionStatementTree) st).getExpression())) {
                return true;
            }
            if (st instanceof IfTree) {
                IfTree it = (IfTree) st;
                ExpressionTree cond = unwrapParens(it.getCondition());
                if (cond instanceof BinaryTree && cond.getKind() == Tree.Kind.NOT_EQUAL_TO
                        && unwrapParens(((BinaryTree) cond).getRightOperand()).getKind() == Tree.Kind.NULL_LITERAL) {
                    StatementTree ts = it.getThenStatement();
                    if (ts instanceof ExpressionStatementTree && isDismissCall(((ExpressionStatementTree) ts).getExpression())) {
                        return true;
                    }
                    if (ts instanceof BlockTree) {
                        for (StatementTree inner : ((BlockTree) ts).getStatements()) {
                            if (inner instanceof ExpressionStatementTree && isDismissCall(((ExpressionStatementTree) inner).getExpression())) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        return false;
    }

    private static boolean isDismissCall(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (!(e instanceof MethodInvocationTree)) {
            return false;
        }
        MethodInvocationTree mi = (MethodInvocationTree) e;
        if (!(mi.getMethodSelect() instanceof MemberSelectTree) || !mi.getArguments().isEmpty()) {
            return false;
        }
        return "dismiss".equals(((MemberSelectTree) mi.getMethodSelect()).getIdentifier().toString());
    }

    private static ExpressionTree unwrapParensAndCasts(ExpressionTree expr) {
        ExpressionTree cur = expr;
        while (cur instanceof ParenthesizedTree || cur instanceof TypeCastTree) {
            cur = cur instanceof ParenthesizedTree
                    ? ((ParenthesizedTree) cur).getExpression()
                    : ((TypeCastTree) cur).getExpression();
        }
        return cur;
    }

    private static boolean isBuilderFactoryCall(ExpressionTree expr) {
        ExpressionTree e = unwrapParensAndCasts(expr);
        if (!(e instanceof MethodInvocationTree)) {
            return false;
        }
        String sel = treeName(((MethodInvocationTree) e).getMethodSelect());
        return "newThemedDialogBuilder".equals(sel)
                || "this.newThemedDialogBuilder".equals(sel)
                || "MainActivity.this.newThemedDialogBuilder".equals(sel);
    }

    private static boolean isBuildDialogHeaderWithDismiss(ExpressionTree expr) {
        ExpressionTree e = unwrapParensAndCasts(expr);
        if (!(e instanceof MethodInvocationTree)) {
            return false;
        }
        MethodInvocationTree mi = (MethodInvocationTree) e;
        String sel = treeName(mi.getMethodSelect());
        return ("buildDialogHeader".equals(sel)
                || "this.buildDialogHeader".equals(sel)
                || "MainActivity.this.buildDialogHeader".equals(sel))
                && mi.getArguments().size() == 4
                && lambdaCallsDismiss(mi.getArguments().get(3));
    }

    private static void verifyDialogDismissControls(CompilationUnitTree cu) {
        ClassTree ct = findUniqueTopLevelClass(cu, "MainActivity");
        MethodTree builderHelper = findUniqueMethod(
                ct,
                "newThemedDialogBuilder",
                Collections.singletonList(new String[]{"ThemePalette", "org.automatest.chaoscontrol.ThemePalette"}),
                false);
        MethodTree headerHelper = findUniqueMethod(
                ct,
                "buildDialogHeader",
                List.of(
                        new String[]{"Context", "android.content.Context"},
                        new String[]{"String", "java.lang.String"},
                        new String[]{"ThemePalette", "org.automatest.chaoscontrol.ThemePalette"},
                        new String[]{"Runnable", "java.lang.Runnable"}),
                false);
        if (headerHelper.getBody() == null) {
            throw new CheckFailure("MainActivity.buildDialogHeader has no body");
        }
        String onDismissParam = headerHelper.getParameters().get(3).getName().toString();
        Set<String> hdrMutated = collectMutatedVars(headerHelper.getBody());
        Set<String> minTouchVars = new HashSet<>();
        boolean[] hdrChecks = new boolean[8]; // [text, cd, click, minW, minimumW, minH, minimumH, addView]
        for (StatementTree stmt : headerHelper.getBody().getStatements()) {
            if (stmt instanceof IfTree || stmt instanceof SwitchTree || stmt instanceof WhileLoopTree
                    || stmt instanceof ForLoopTree || stmt instanceof TryTree) {
                throw new CheckFailure("MainActivity.buildDialogHeader must not conditionally wrap closeBtn setup");
            }
            if (stmt instanceof VariableTree) {
                VariableTree vt = (VariableTree) stmt;
                String vn = vt.getName().toString();
                if (isIntType(vt.getType()) && vt.getInitializer() != null && !hdrMutated.contains(vn)) {
                    Double dpVal = minTouchDpArg(vt.getInitializer(), "dp", 0);
                    if (dpVal != null && dpVal >= 40.0) {
                        minTouchVars.add(vn);
                    }
                }
                continue;
            }
            if (!(stmt instanceof ExpressionStatementTree)
                    || !(((ExpressionStatementTree) stmt).getExpression() instanceof MethodInvocationTree)) {
                continue;
            }
            MethodInvocationTree node = (MethodInvocationTree) ((ExpressionStatementTree) stmt).getExpression();
            if (!(node.getMethodSelect() instanceof MemberSelectTree)) {
                continue;
            }
            MemberSelectTree ms = (MemberSelectTree) node.getMethodSelect();
            String recv = treeName(unwrapParensAndCasts(ms.getExpression()));
            String mName = ms.getIdentifier().toString();
            List<? extends ExpressionTree> args = node.getArguments();
            if ("header".equals(recv) && "addView".equals(mName) && args.size() == 1
                    && "closeBtn".equals(treeName(unwrapParens(args.get(0))))) {
                hdrChecks[7] = true;
            } else if ("closeBtn".equals(recv)) {
                if ("setText".equals(mName)) {
                    String txt = args.size() == 1 ? stringLiteralValue(args.get(0)) : null;
                    hdrChecks[0] = txt != null && txt.startsWith("\u2715");
                } else if ("setContentDescription".equals(mName)) {
                    String cd = args.size() == 1 ? stringLiteralValue(args.get(0)) : null;
                    hdrChecks[1] = cd != null && !cd.trim().isEmpty();
                } else if ("setOnClickListener".equals(mName) && args.size() == 1) {
                    if (unwrapParensAndCasts(args.get(0)).getKind() == Tree.Kind.NULL_LITERAL) {
                        throw new CheckFailure("MainActivity.buildDialogHeader closeBtn must not clear click listener");
                    }
                    hdrChecks[2] = hasUnconditionalReceiverRun(args.get(0), onDismissParam);
                } else if ("setMinWidth".equals(mName) || "setMinimumWidth".equals(mName)
                        || "setMinHeight".equals(mName) || "setMinimumHeight".equals(mName)) {
                    boolean ok = false;
                    if (args.size() == 1) {
                        String argName = treeName(unwrapParens(args.get(0)));
                        Double dpVal = minTouchDpArg(args.get(0), "dp", 0);
                        ok = (argName != null && minTouchVars.contains(argName))
                                || (dpVal != null && dpVal >= 40.0);
                    }
                    if ("setMinWidth".equals(mName)) hdrChecks[3] = ok;
                    else if ("setMinimumWidth".equals(mName)) hdrChecks[4] = ok;
                    else if ("setMinHeight".equals(mName)) hdrChecks[5] = ok;
                    else hdrChecks[6] = ok;
                }
            }
        }
        String[] hdrLabels = {"✕ text", "contentDescription", "onDismiss.run()", "minWidth>=40dp", "minimumWidth>=40dp", "minHeight>=40dp", "minimumHeight>=40dp", "header.addView(closeBtn)"};
        for (int i = 0; i < hdrChecks.length; i++) {
            if (!hdrChecks[i]) {
                throw new CheckFailure("MainActivity.buildDialogHeader closeBtn missing " + hdrLabels[i]);
            }
        }

        int[] rawBuilderCount = new int[1];
        int[] themedCallCount = new int[1];
        Set<String> classMutated = collectMutatedVars(ct);
        new TreeScanner<Void, Void>() {
            private MethodTree curMethod;
            private Set<String> validHeaderVars = new HashSet<>();
            private final Set<MethodInvocationTree> checkedFactoryCalls = Collections.newSetFromMap(new IdentityHashMap<>());

            @Override
            public Void visitMethod(MethodTree node, Void p) {
                MethodTree prevM = curMethod;
                Set<String> prevH = new HashSet<>(validHeaderVars);
                curMethod = node;
                validHeaderVars = new HashSet<>();
                try {
                    return super.visitMethod(node, p);
                } finally {
                    curMethod = prevM;
                    validHeaderVars = prevH;
                }
            }

            @Override
            public Void visitBlock(BlockTree node, Void p) {
                Set<String> prevH = new HashSet<>(validHeaderVars);
                try {
                    return super.visitBlock(node, p);
                } finally {
                    validHeaderVars = prevH;
                }
            }

            @Override
            public Void visitNewClass(NewClassTree node, Void p) {
                Tree id = node.getIdentifier();
                if (typeMatches(id, "AlertDialog.Builder", "android.app.AlertDialog.Builder")
                        || typeMatches(id, "Builder", "android.app.AlertDialog.Builder")) {
                    rawBuilderCount[0]++;
                    if (curMethod != builderHelper) {
                        throw new CheckFailure("Raw AlertDialog.Builder outside newThemedDialogBuilder");
                    }
                } else if (typeMatches(id, "Dialog", "android.app.Dialog")) {
                    throw new CheckFailure("Raw Dialog disallowed in MainActivity");
                }
                return super.visitNewClass(node, p);
            }

            @Override
            public Void visitVariable(VariableTree node, Void p) {
                String n = node.getName().toString();
                ExpressionTree init = node.getInitializer();
                if (init != null && !classMutated.contains(n) && isBuildDialogHeaderWithDismiss(init)) {
                    validHeaderVars.add(n);
                } else {
                    validHeaderVars.remove(n);
                }
                return super.visitVariable(node, p);
            }

            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
                if (isBuilderFactoryCall(node)) {
                    if (!checkedFactoryCalls.contains(node)) {
                        throw new CheckFailure("newThemedDialogBuilder() escaped fluent setCustomTitle() chain");
                    }
                    themedCallCount[0]++;
                    return super.visitMethodInvocation(node, p);
                }
                if (node.getMethodSelect() instanceof MemberSelectTree) {
                    MemberSelectTree ms = (MemberSelectTree) node.getMethodSelect();
                    if (isRootedInThemedBuilder(ms.getExpression())) {
                        MethodInvocationTree root = findThemedBuilderRoot(node);
                        checkedFactoryCalls.add(root);
                        if (!chainEndsWithValidatedCustomTitle(node, validHeaderVars)) {
                            throw new CheckFailure(
                                    "Dialog fluent chain missing final setCustomTitle(<buildDialogHeader with dismiss>)");
                        }
                    }
                }
                return super.visitMethodInvocation(node, p);
            }
        }.scan(ct, null);
        if (rawBuilderCount[0] != 1) {
            throw new CheckFailure("Expected exactly 1 new AlertDialog.Builder() in MainActivity, found " + rawBuilderCount[0]);
        }
        if (themedCallCount[0] < 2) {
            throw new CheckFailure("Expected >=2 newThemedDialogBuilder() calls in MainActivity, found " + themedCallCount[0]);
        }
    }

    private static MethodInvocationTree findThemedBuilderRoot(MethodInvocationTree tip) {
        ExpressionTree cur = tip;
        while (cur instanceof MethodInvocationTree) {
            MethodInvocationTree mi = (MethodInvocationTree) cur;
            if (isBuilderFactoryCall(mi)) {
                return mi;
            }
            if (mi.getMethodSelect() instanceof MemberSelectTree) {
                cur = unwrapParensAndCasts(((MemberSelectTree) mi.getMethodSelect()).getExpression());
            } else {
                break;
            }
        }
        return tip;
    }

    private static boolean isRootedInThemedBuilder(ExpressionTree expr) {
        ExpressionTree cur = unwrapParensAndCasts(expr);
        while (cur instanceof MethodInvocationTree) {
            MethodInvocationTree mi = (MethodInvocationTree) cur;
            if (isBuilderFactoryCall(mi)) {
                return true;
            }
            if (mi.getMethodSelect() instanceof MemberSelectTree) {
                cur = unwrapParensAndCasts(((MemberSelectTree) mi.getMethodSelect()).getExpression());
            } else {
                break;
            }
        }
        return false;
    }

    private static boolean chainEndsWithValidatedCustomTitle(MethodInvocationTree tip, Set<String> validHeaderVars) {
        ExpressionTree cur = tip;
        while (cur instanceof MethodInvocationTree) {
            MethodInvocationTree mi = (MethodInvocationTree) cur;
            if (mi.getMethodSelect() instanceof MemberSelectTree) {
                MemberSelectTree ms = (MemberSelectTree) mi.getMethodSelect();
                String mName = ms.getIdentifier().toString();
                if ("setTitle".equals(mName)) {
                    return false;
                }
                if ("setCustomTitle".equals(mName)) {
                    if (mi.getArguments().size() != 1) {
                        return false;
                    }
                    ExpressionTree arg0 = unwrapParensAndCasts(mi.getArguments().get(0));
                    String argName = treeName(arg0);
                    return (argName != null && validHeaderVars.contains(argName))
                            || isBuildDialogHeaderWithDismiss(arg0);
                }
                cur = unwrapParensAndCasts(ms.getExpression());
            } else {
                break;
            }
        }
        return false;
    }

    private static void runCheck(
            JavaCompiler compiler,
            StandardJavaFileManager fm,
            String palettePath,
            String guidePath,
            String mainPath,
            String mirrorPath) throws IOException {
        if (palettePath != null) {
            try {
                inspectPalette(parseFile(compiler, fm, Path.of(palettePath)));
            } catch (CheckFailure cf) {
                System.out.println("PALETTE_ERR:" + sanitizeMsg(cf.getMessage()));
            }
        }
        if (guidePath != null) {
            CompilationUnitTree guideCu = null;
            try {
                guideCu = parseFile(compiler, fm, Path.of(guidePath));
            } catch (CheckFailure cf) {
                System.out.println("GUIDE_ERR:" + sanitizeMsg(cf.getMessage()));
                System.out.println("GUIDE_TYPE_ERR:" + sanitizeMsg(cf.getMessage()));
                System.out.println("GUIDE_DISMISS_ERR:" + sanitizeMsg(cf.getMessage()));
            }
            if (guideCu != null) {
                try {
                    String tok = verifyDarkStrokeMethod(
                            guideCu,
                            "ChaosGuideOverlayManager",
                            "styleStopPill",
                            "TextView",
                            "android.widget.TextView",
                            Set.of("hudLabelStroke"));
                    System.out.println("GUIDE_OK:" + tok);
                } catch (CheckFailure cf) {
                    System.out.println("GUIDE_ERR:" + sanitizeMsg(cf.getMessage()));
                }
                try {
                    verifyTypographyScale(guideCu, "ChaosGuideOverlayManager", false, 0, 2);
                    System.out.println("GUIDE_TYPE_OK:2");
                } catch (CheckFailure cf) {
                    System.out.println("GUIDE_TYPE_ERR:" + sanitizeMsg(cf.getMessage()));
                }
                try {
                    verifyGuideDismissControl(guideCu);
                    System.out.println("GUIDE_DISMISS_OK:1");
                } catch (CheckFailure cf) {
                    System.out.println("GUIDE_DISMISS_ERR:" + sanitizeMsg(cf.getMessage()));
                }
            }
        }
        if (mainPath != null) {
            CompilationUnitTree mainCu = null;
            try {
                mainCu = parseFile(compiler, fm, Path.of(mainPath));
            } catch (CheckFailure cf) {
                System.out.println("MAIN_ERR:" + sanitizeMsg(cf.getMessage()));
                System.out.println("SWITCH_ERR:" + sanitizeMsg(cf.getMessage()));
                System.out.println("MAIN_TYPE_ERR:" + sanitizeMsg(cf.getMessage()));
                System.out.println("MAIN_FRAME_ERR:" + sanitizeMsg(cf.getMessage()));
                System.out.println("MAIN_DISMISS_ERR:" + sanitizeMsg(cf.getMessage()));
                System.out.println("MAIN_CTA_ERR:" + sanitizeMsg(cf.getMessage()));
            }
            if (mainCu != null) {
                try {
                    String tok = verifyDarkStrokeMethod(
                            mainCu,
                            "MainActivity",
                            "stylePrimaryButton",
                            "Button",
                            "android.widget.Button",
                            Set.of("border", "accentOnPrimary"));
                    System.out.println("MAIN_OK:" + tok);
                } catch (CheckFailure cf) {
                    System.out.println("MAIN_ERR:" + sanitizeMsg(cf.getMessage()));
                }
                try {
                    verifySwitchStyling(mainCu);
                    System.out.println("SWITCH_OK:4");
                } catch (CheckFailure cf) {
                    System.out.println("SWITCH_ERR:" + sanitizeMsg(cf.getMessage()));
                }
                try {
                    verifyTypographyScale(mainCu, "MainActivity", true, 24, 14);
                    System.out.println("MAIN_TYPE_OK:3");
                } catch (CheckFailure cf) {
                    System.out.println("MAIN_TYPE_ERR:" + sanitizeMsg(cf.getMessage()));
                }
                try {
                    verifyNeutralFraming(mainCu, "MainActivity", true);
                    System.out.println("MAIN_FRAME_OK:1");
                } catch (CheckFailure cf) {
                    System.out.println("MAIN_FRAME_ERR:" + sanitizeMsg(cf.getMessage()));
                }
                try {
                    verifyDialogDismissControls(mainCu);
                    System.out.println("MAIN_DISMISS_OK:2");
                } catch (CheckFailure cf) {
                    System.out.println("MAIN_DISMISS_ERR:" + sanitizeMsg(cf.getMessage()));
                }
                try {
                    verifyPrimaryCtaAndCalmPills(mainCu);
                    System.out.println("MAIN_CTA_OK:1");
                } catch (CheckFailure cf) {
                    System.out.println("MAIN_CTA_ERR:" + sanitizeMsg(cf.getMessage()));
                }
            }
        }
        if (mirrorPath != null) {
            CompilationUnitTree mirrorCu = null;
            try {
                mirrorCu = parseFile(compiler, fm, Path.of(mirrorPath));
            } catch (CheckFailure cf) {
                System.out.println("MIRROR_TYPE_ERR:" + sanitizeMsg(cf.getMessage()));
                System.out.println("MIRROR_FRAME_ERR:" + sanitizeMsg(cf.getMessage()));
                System.out.println("MIRROR_PILL_ERR:" + sanitizeMsg(cf.getMessage()));
            }
            if (mirrorCu != null) {
                try {
                    verifyTypographyScale(mirrorCu, "LiveScreenMirrorActivity", false, 0, 3);
                    System.out.println("MIRROR_TYPE_OK:3");
                } catch (CheckFailure cf) {
                    System.out.println("MIRROR_TYPE_ERR:" + sanitizeMsg(cf.getMessage()));
                }
                try {
                    verifyNeutralFraming(mirrorCu, "LiveScreenMirrorActivity", false);
                    System.out.println("MIRROR_FRAME_OK:1");
                } catch (CheckFailure cf) {
                    System.out.println("MIRROR_FRAME_ERR:" + sanitizeMsg(cf.getMessage()));
                }
                try {
                    verifyMirrorCalmPill(mirrorCu);
                    System.out.println("MIRROR_PILL_OK:1");
                } catch (CheckFailure cf) {
                    System.out.println("MIRROR_PILL_ERR:" + sanitizeMsg(cf.getMessage()));
                }
            }
        }
    }

    private static String methodSimpleName(ExpressionTree sel) {
        if (sel instanceof IdentifierTree) {
            return ((IdentifierTree) sel).getName().toString();
        }
        if (sel instanceof MemberSelectTree) {
            return ((MemberSelectTree) sel).getIdentifier().toString();
        }
        return null;
    }

    private static boolean isCurrentPaletteDarkExpr(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (!(e instanceof MemberSelectTree)) {
            return false;
        }
        MemberSelectTree ms = (MemberSelectTree) e;
        if (!"dark".equals(ms.getIdentifier().toString())) {
            return false;
        }
        ExpressionTree recv = unwrapParens(ms.getExpression());
        if (!(recv instanceof MethodInvocationTree)) {
            return false;
        }
        MethodInvocationTree mi = (MethodInvocationTree) recv;
        return "currentPalette".equals(methodSimpleName(mi.getMethodSelect())) && mi.getArguments().isEmpty();
    }

    private static boolean startsWithDotLiteral(ExpressionTree expr) {
        ExpressionTree e = unwrapParens(expr);
        if (e instanceof LiteralTree && e.getKind() == Tree.Kind.STRING_LITERAL) {
            return String.valueOf(((LiteralTree) e).getValue()).startsWith("● ");
        }
        if (e instanceof BinaryTree && e.getKind() == Tree.Kind.PLUS) {
            return startsWithDotLiteral(((BinaryTree) e).getLeftOperand());
        }
        return false;
    }

    private static boolean isDotPrefixCond(ConditionalExpressionTree ce, String palVar) {
        boolean condOk = palVar != null
                ? isDarkFlagExpr(ce.getCondition(), palVar)
                : isCurrentPaletteDarkExpr(ce.getCondition());
        if (!condOk) {
            return false;
        }
        if (startsWithDotLiteral(ce.getFalseExpression())) {
            return false;
        }
        ExpressionTree te = unwrapParens(ce.getTrueExpression());
        if (te instanceof BinaryTree && te.getKind() == Tree.Kind.PLUS) {
            ExpressionTree left = unwrapParens(((BinaryTree) te).getLeftOperand());
            return left instanceof LiteralTree && "● ".equals(((LiteralTree) left).getValue());
        }
        return false;
    }

    private static boolean isDarkBorderStrokeCall(StatementTree stmt, String palVar, String expectedRecv) {
        if (!(stmt instanceof IfTree)) {
            return false;
        }
        IfTree it = (IfTree) stmt;
        if (!isDarkFlagExpr(it.getCondition(), palVar) || it.getElseStatement() != null) {
            return false;
        }
        List<StatementTree> stmts = it.getThenStatement() instanceof BlockTree
                ? new ArrayList<>(((BlockTree) it.getThenStatement()).getStatements())
                : Collections.singletonList(it.getThenStatement());
        boolean lastValid = false;
        boolean sawStroke = false;
        for (StatementTree s : stmts) {
            if (s instanceof ExpressionStatementTree) {
                ExpressionTree e = unwrapParens(((ExpressionStatementTree) s).getExpression());
                if (e instanceof MethodInvocationTree) {
                    MethodInvocationTree mi = (MethodInvocationTree) e;
                    if ("setStroke".equals(methodSimpleName(mi.getMethodSelect()))) {
                        if (expectedRecv != null) {
                            if (!(mi.getMethodSelect() instanceof MemberSelectTree)) {
                                continue;
                            }
                            String recv = treeName(((MemberSelectTree) mi.getMethodSelect()).getExpression());
                            if (!expectedRecv.equals(recv)) {
                                continue;
                            }
                        }
                        sawStroke = true;
                        lastValid = false;
                        if (mi.getArguments().size() == 2) {
                            String w = mi.getArguments().get(0).toString().replaceAll("\\s+", "");
                            String c = mi.getArguments().get(1).toString().replaceAll("\\s+", "");
                            if ("Math.max(1,dp(1))".equals(w) && (palVar + ".border").equals(c)) {
                                lastValid = true;
                            }
                        }
                    }
                }
            }
        }
        return sawStroke && lastValid;
    }

    private static void verifyPrimaryCtaAndCalmPills(CompilationUnitTree cu) {
        ClassTree ct = findUniqueTopLevelClass(cu, "MainActivity");
        MethodTree sp = findUniqueMethod(
                ct,
                "stylePill",
                Arrays.asList(
                        new String[]{"TextView", "android.widget.TextView"},
                        new String[]{"String", "java.lang.String"},
                        new String[]{"int", "int"},
                        new String[]{"int", "int"},
                        new String[]{"ThemePalette", "org.automatest.chaoscontrol.ThemePalette"}),
                false);
        String pillParam = sp.getParameters().get(0).getName().toString();
        String palName = sp.getParameters().get(4).getName().toString();
        String[] pillBgVar = new String[1];
        boolean[] pillSetTextOk = new boolean[1];
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
                String mn = methodSimpleName(node.getMethodSelect());
                String recv = node.getMethodSelect() instanceof MemberSelectTree
                        ? treeName(((MemberSelectTree) node.getMethodSelect()).getExpression())
                        : null;
                if (pillParam.equals(recv) && "setBackground".equals(mn) && node.getArguments().size() == 1) {
                    pillBgVar[0] = treeName(unwrapParens(node.getArguments().get(0)));
                } else if (pillParam.equals(recv) && "setText".equals(mn) && node.getArguments().size() == 1) {
                    ExpressionTree arg = unwrapParens(node.getArguments().get(0));
                    if (arg instanceof ConditionalExpressionTree && isDotPrefixCond((ConditionalExpressionTree) arg, palName)) {
                        pillSetTextOk[0] = true;
                    }
                }
                return super.visitMethodInvocation(node, p);
            }
        }.scan(sp.getBody(), null);
        String bgVar = pillBgVar[0];
        boolean[] spFlags = new boolean[2]; // [darkStroke, outsideStroke]
        new TreeScanner<Void, Boolean>() {
            @Override
            public Void visitIf(IfTree node, Boolean inDarkGuard) {
                if (bgVar != null && isDarkBorderStrokeCall(node, palName, bgVar)) {
                    spFlags[0] = true;
                    return super.visitIf(node, true);
                }
                return super.visitIf(node, inDarkGuard);
            }

            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Boolean inDarkGuard) {
                if ("setStroke".equals(methodSimpleName(node.getMethodSelect())) && !Boolean.TRUE.equals(inDarkGuard)) {
                    spFlags[1] = true;
                }
                return super.visitMethodInvocation(node, inDarkGuard);
            }
        }.scan(sp.getBody(), false);
        if (!pillSetTextOk[0] || bgVar == null || !spFlags[0] || spFlags[1]) {
            throw new CheckFailure("MainActivity.stylePill() must guard p.border stroke on pill background and '● ' prefix with if (p.dark) / p.dark ?");
        }

        MethodTree rs = findUniqueMethod(ct, "refreshStatuses", List.of(), false);
        Map<String, String[]> expected = Map.of(
                "Shizuku Not Running", new String[]{"grantShizukuBtn", "styleSecondaryButton"},
                "Grant Shizuku", new String[]{"grantShizukuBtn", "stylePrimaryButton"},
                "Shizuku Bound", new String[]{"grantShizukuBtn", "styleSecondaryButton"},
                "Bind UID 2000", new String[]{"grantShizukuBtn", "stylePrimaryButton"},
                "Stop Agent Relay", new String[]{"connectToggleBtn", "styleSecondaryButton"},
                "Cancel / Stop", new String[]{"connectToggleBtn", "styleSecondaryButton"},
                "Start Agent Relay", new String[]{"connectToggleBtn", "stylePrimaryButton"});
        Set<String> matched = new HashSet<>();
        Set<StatementTree> allowedStyleStmts = Collections.newSetFromMap(new IdentityHashMap<>());
        new TreeScanner<Void, Void>() {
            private void checkBranch(StatementTree branch) {
                if (branch == null || branch instanceof IfTree) {
                    return;
                }
                String label = null;
                String textRecv = null;
                List<String[]> styles = new ArrayList<>();
                List<StatementTree> styleStmts = new ArrayList<>();
                List<? extends StatementTree> stmts = branch instanceof BlockTree
                        ? ((BlockTree) branch).getStatements()
                        : Collections.singletonList(branch);
                for (StatementTree s : stmts) {
                    if (!(s instanceof ExpressionStatementTree)) continue;
                    ExpressionTree e = unwrapParens(((ExpressionStatementTree) s).getExpression());
                    if (!(e instanceof MethodInvocationTree)) continue;
                    MethodInvocationTree mi = (MethodInvocationTree) e;
                    String mn = methodSimpleName(mi.getMethodSelect());
                    if ("setText".equals(mn) && mi.getArguments().size() == 1) {
                        ExpressionTree arg = unwrapParens(mi.getArguments().get(0));
                        if (arg instanceof LiteralTree && arg.getKind() == Tree.Kind.STRING_LITERAL) {
                            label = (String) ((LiteralTree) arg).getValue();
                            if (mi.getMethodSelect() instanceof MemberSelectTree) {
                                textRecv = treeName(((MemberSelectTree) mi.getMethodSelect()).getExpression());
                            }
                        }
                    } else if (("stylePrimaryButton".equals(mn) || "styleSecondaryButton".equals(mn))
                            && mi.getArguments().size() == 2) {
                        String btnArg = treeName(unwrapParens(mi.getArguments().get(0)));
                        styles.add(new String[]{mn, btnArg == null ? "" : btnArg});
                        styleStmts.add(s);
                    }
                }
                if (label != null && expected.containsKey(label)) {
                    String[] want = expected.get(label);
                    if (want[0].equals(textRecv)
                            && styles.size() == 1
                            && want[1].equals(styles.get(0)[0])
                            && want[0].equals(styles.get(0)[1])) {
                        matched.add(label);
                        allowedStyleStmts.addAll(styleStmts);
                    } else {
                        throw new CheckFailure("MainActivity.refreshStatuses() wrong CTA style/target for '" + label + "'");
                    }
                }
            }

            @Override
            public Void visitIf(IfTree node, Void p) {
                checkBranch(node.getThenStatement());
                checkBranch(node.getElseStatement());
                return super.visitIf(node, p);
            }
        }.scan(rs.getBody(), null);
        if (matched.size() != expected.size()) {
            Set<String> missing = new TreeSet<>(expected.keySet());
            missing.removeAll(matched);
            throw new CheckFailure("MainActivity.refreshStatuses() missing single-primary-CTA states: " + missing);
        }
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitExpressionStatement(ExpressionStatementTree node, Void p) {
                ExpressionTree e = unwrapParens(node.getExpression());
                if (e instanceof MethodInvocationTree) {
                    MethodInvocationTree mi = (MethodInvocationTree) e;
                    String mn = methodSimpleName(mi.getMethodSelect());
                    if (("stylePrimaryButton".equals(mn) || "styleSecondaryButton".equals(mn))
                            && !allowedStyleStmts.contains(node)) {
                        String btnArg = mi.getArguments().size() >= 1 ? treeName(unwrapParens(mi.getArguments().get(0))) : "";
                        if ("grantShizukuBtn".equals(btnArg) || "connectToggleBtn".equals(btnArg)) {
                            throw new CheckFailure("MainActivity.refreshStatuses() unexpected CTA restyle of " + btnArg);
                        }
                    }
                }
                return super.visitExpressionStatement(node, p);
            }
        }.scan(rs.getBody(), null);

        checkButtonStyleMethod(ct, "stylePrimaryButton", 14.0, "Typeface.DEFAULT_BOLD", "dp(14),dp(10),dp(14),dp(10)", false);
        checkButtonStyleMethod(ct, "styleSecondaryButton", 12.5, "Typeface.DEFAULT", "dp(12),dp(8),dp(12),dp(8)", true);
    }

    private static void checkButtonStyleMethod(
            ClassTree ct, String name, double wantSp, String wantTypeface, String wantPadding, boolean requireSecondaryStroke) {
        MethodTree mt = findUniqueMethod(
                ct,
                name,
                Arrays.asList(
                        new String[]{"Button", "android.widget.Button"},
                        new String[]{"ThemePalette", "org.automatest.chaoscontrol.ThemePalette"}),
                false);
        String btnP = mt.getParameters().get(0).getName().toString();
        String palP = mt.getParameters().get(1).getName().toString();
        Boolean[] state = new Boolean[4]; // [sizeOk, tfOk, padOk, strokeOk]
        for (StatementTree s : mt.getBody().getStatements()) {
            if (!(s instanceof ExpressionStatementTree)) continue;
            ExpressionTree e = unwrapParens(((ExpressionStatementTree) s).getExpression());
            if (!(e instanceof MethodInvocationTree)) continue;
            MethodInvocationTree mi = (MethodInvocationTree) e;
            String mn = methodSimpleName(mi.getMethodSelect());
            String recv = mi.getMethodSelect() instanceof MemberSelectTree
                    ? treeName(((MemberSelectTree) mi.getMethodSelect()).getExpression())
                    : null;
            if (btnP.equals(recv) && "setTextSize".equals(mn)) {
                Double spVal = mi.getArguments().size() == 2 ? numericLiteralValue(mi.getArguments().get(1)) : null;
                String unit = mi.getArguments().size() == 2 ? treeName(unwrapParens(mi.getArguments().get(0))) : null;
                state[0] = "TypedValue.COMPLEX_UNIT_SP".equals(unit) && spVal != null && Math.abs(spVal - wantSp) < 1e-6;
            } else if (btnP.equals(recv) && "setTypeface".equals(mn)) {
                String tf = mi.getArguments().size() == 1 ? treeName(unwrapParens(mi.getArguments().get(0))) : null;
                state[1] = wantTypeface.equals(tf);
            } else if (btnP.equals(recv) && "setPadding".equals(mn)) {
                StringBuilder pb = new StringBuilder();
                for (int i = 0; i < mi.getArguments().size(); i++) {
                    if (i > 0) pb.append(',');
                    pb.append(mi.getArguments().get(i).toString().replaceAll("\\s+", ""));
                }
                state[2] = wantPadding.equals(pb.toString());
            } else if (requireSecondaryStroke && "setStroke".equals(mn)) {
                String w = mi.getArguments().size() == 2 ? mi.getArguments().get(0).toString().replaceAll("\\s+", "") : "";
                String c = mi.getArguments().size() == 2 ? mi.getArguments().get(1).toString().replaceAll("\\s+", "") : "";
                state[3] = "Math.max(1,dp(1))".equals(w) && (palP + ".btnSecondaryStroke").equals(c);
            }
        }
        if (!Boolean.TRUE.equals(state[0]) || !Boolean.TRUE.equals(state[1]) || !Boolean.TRUE.equals(state[2])
                || (requireSecondaryStroke && !Boolean.TRUE.equals(state[3]))) {
            throw new CheckFailure("MainActivity." + name + "() must restore " + wantSp + "sp " + wantTypeface + " padding"
                    + (requireSecondaryStroke ? " and min-1px btnSecondaryStroke" : ""));
        }
    }

    private static void verifyMirrorCalmPill(CompilationUnitTree cu) {
        ClassTree ct = findUniqueTopLevelClass(cu, "LiveScreenMirrorActivity");
        MethodTree mt = findUniqueMethod(ct, "applyTheme", List.of(), false);
        String[] pillBgVar = new String[1];
        boolean[] textChecks = new boolean[2]; // [stripDot, setTextDotCond]
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
                String mn = methodSimpleName(node.getMethodSelect());
                String recv = node.getMethodSelect() instanceof MemberSelectTree
                        ? treeName(((MemberSelectTree) node.getMethodSelect()).getExpression())
                        : null;
                if ("telemetryPill".equals(recv) && "setBackground".equals(mn) && node.getArguments().size() == 1) {
                    pillBgVar[0] = treeName(unwrapParens(node.getArguments().get(0)));
                } else if ("telemetryPill".equals(recv) && "setText".equals(mn) && node.getArguments().size() == 1) {
                    ExpressionTree arg = unwrapParens(node.getArguments().get(0));
                    if (arg instanceof ConditionalExpressionTree && isDotPrefixCond((ConditionalExpressionTree) arg, "p")) {
                        textChecks[1] = true;
                    }
                } else if ("startsWith".equals(mn) && node.getArguments().size() == 1) {
                    ExpressionTree a0 = unwrapParens(node.getArguments().get(0));
                    if (a0 instanceof LiteralTree && "● ".equals(((LiteralTree) a0).getValue())) {
                        textChecks[0] = true;
                    }
                }
                return super.visitMethodInvocation(node, p);
            }
        }.scan(mt.getBody(), null);
        String bgVar = pillBgVar[0];
        boolean[] flags = new boolean[2]; // [darkStroke, outsideStroke]
        new TreeScanner<Void, Boolean>() {
            @Override
            public Void visitIf(IfTree node, Boolean inDarkGuard) {
                if (bgVar != null && isDarkBorderStrokeCall(node, "p", bgVar)) {
                    flags[0] = true;
                    return super.visitIf(node, true);
                }
                return super.visitIf(node, inDarkGuard);
            }

            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Boolean inDarkGuard) {
                if (bgVar != null && "setStroke".equals(methodSimpleName(node.getMethodSelect()))
                        && node.getMethodSelect() instanceof MemberSelectTree
                        && bgVar.equals(treeName(((MemberSelectTree) node.getMethodSelect()).getExpression()))
                        && !Boolean.TRUE.equals(inDarkGuard)) {
                    flags[1] = true;
                }
                return super.visitMethodInvocation(node, inDarkGuard);
            }
        }.scan(mt.getBody(), false);
        if (bgVar == null || !flags[0] || flags[1] || !textChecks[0] || !textChecks[1]) {
            throw new CheckFailure("LiveScreenMirrorActivity.applyTheme() must guard telemetryPill p.border stroke and '● ' prefix with p.dark");
        }
        MethodTree om = findUniqueMethod(
                ct,
                "onStreamMessage",
                Collections.singletonList(new String[]{"JSONObject", "org.json.JSONObject"}),
                false);
        boolean[] omDotOk = new boolean[1];
        new TreeScanner<Void, Void>() {
            @Override
            public Void visitMethodInvocation(MethodInvocationTree node, Void p) {
                String mn = methodSimpleName(node.getMethodSelect());
                String recv = node.getMethodSelect() instanceof MemberSelectTree
                        ? treeName(((MemberSelectTree) node.getMethodSelect()).getExpression())
                        : null;
                if ("telemetryPill".equals(recv) && "setText".equals(mn) && node.getArguments().size() == 1) {
                    ExpressionTree arg = unwrapParens(node.getArguments().get(0));
                    if (arg instanceof ConditionalExpressionTree && isDotPrefixCond((ConditionalExpressionTree) arg, null)) {
                        omDotOk[0] = true;
                    }
                }
                return super.visitMethodInvocation(node, p);
            }
        }.scan(om.getBody(), null);
        if (!omDotOk[0]) {
            throw new CheckFailure("LiveScreenMirrorActivity.onStreamMessage() must guard telemetryPill '● ' prefix with currentPalette().dark");
        }
    }

    private static String[] parseSpec(String[] parts, boolean b64Paths) {
        if (parts.length == 0 || (parts.length % 2) != 0) {
            return null;
        }
        String palettePath = null;
        String guidePath = null;
        String mainPath = null;
        String mirrorPath = null;
        Base64.Decoder dec = b64Paths ? Base64.getDecoder() : null;
        for (int i = 0; i < parts.length; i += 2) {
            String rawVal = parts[i + 1];
            String val;
            if (dec != null) {
                try {
                    val = new String(dec.decode(rawVal), StandardCharsets.UTF_8);
                } catch (IllegalArgumentException badB64) {
                    return null;
                }
            } else {
                val = rawVal;
            }
            if ("--palette".equals(parts[i])) {
                if (palettePath != null) {
                    return null;
                }
                palettePath = val;
            } else if ("--guide".equals(parts[i])) {
                if (guidePath != null) {
                    return null;
                }
                guidePath = val;
            } else if ("--main".equals(parts[i])) {
                if (mainPath != null) {
                    return null;
                }
                mainPath = val;
            } else if ("--mirror".equals(parts[i])) {
                if (mirrorPath != null) {
                    return null;
                }
                mirrorPath = val;
            } else {
                return null;
            }
        }
        return new String[]{palettePath, guidePath, mainPath, mirrorPath};
    }

    public static void main(String[] args) throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            System.err.println("System JavaCompiler unavailable");
            System.exit(2);
        }
        if (args.length == 1 && "--batch".equals(args[0])) {
            try (StandardJavaFileManager fm = compiler.getStandardFileManager(null, Locale.ROOT, StandardCharsets.UTF_8);
                 java.io.BufferedReader br = new java.io.BufferedReader(
                         new java.io.InputStreamReader(System.in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty()) {
                        System.out.println("BATCH_ERR:empty request");
                        System.out.println("END");
                        System.out.flush();
                        continue;
                    }
                    String[] spec = parseSpec(trimmed.split(" "), true);
                    if (spec == null) {
                        System.out.println("BATCH_ERR:invalid request");
                        System.out.println("END");
                        System.out.flush();
                        continue;
                    }
                    runCheck(compiler, fm, spec[0], spec[1], spec[2], spec[3]);
                    System.out.println("END");
                    System.out.flush();
                }
            }
            return;
        }
        String[] spec = parseSpec(args, false);
        if (spec == null) {
            System.err.println("Invalid arguments: expected unique pairs of --palette|--guide|--main|--mirror <path> or --batch");
            System.exit(2);
        }
        try (StandardJavaFileManager fm = compiler.getStandardFileManager(null, Locale.ROOT, StandardCharsets.UTF_8)) {
            runCheck(compiler, fm, spec[0], spec[1], spec[2], spec[3]);
        }
    }
}
"""

_AST_LOCK = threading.Lock()
_AST_DIR: tempfile.TemporaryDirectory[str] | None = None
_AST_JAVA_BIN: str | None = None
_AST_PROC: subprocess.Popen[str] | None = None
_AST_STDERR_THREAD: threading.Thread | None = None
_AST_STDERR_TAIL: collections.deque[str] = collections.deque(maxlen=64)
_AST_ATEXIT_REGISTERED = False
_AST_BATCH_TIMEOUT_SEC = 60.0
_XML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)


def _format_stderr_tail() -> str:
    if not _AST_STDERR_TAIL:
        return ""
    joined = " | ".join(line for line in _AST_STDERR_TAIL if line).strip()
    if len(joined) > 1024:
        joined = joined[-1024:]
    return f" (stderr: {joined})" if joined else ""


def _drain_stderr(stream, tail: collections.deque[str]) -> None:
    try:
        while True:
            line = stream.readline()
            if not line:
                return
            tail.append(line.rstrip("\r\n"))
    except (OSError, ValueError):
        return


def _stop_ast_worker_locked() -> None:
    global _AST_PROC, _AST_STDERR_THREAD
    proc = _AST_PROC
    err_thread = _AST_STDERR_THREAD
    _AST_PROC = None
    _AST_STDERR_THREAD = None
    if proc is None:
        return
    try:
        if proc.stdin is not None:
            proc.stdin.close()
    except OSError:
        pass
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
    except OSError:
        pass
    if err_thread is not None:
        err_thread.join(timeout=1.0)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _cleanup_ast_helper() -> None:
    global _AST_DIR, _AST_JAVA_BIN
    with _AST_LOCK:
        _stop_ast_worker_locked()
        if _AST_DIR is not None:
            _AST_DIR.cleanup()
            _AST_DIR = None
        _AST_JAVA_BIN = None


def _ensure_ast_helper_locked() -> tuple[Path | None, str | None, str]:
    global _AST_DIR, _AST_JAVA_BIN, _AST_ATEXIT_REGISTERED
    if _AST_DIR is not None and _AST_JAVA_BIN is not None:
        return Path(_AST_DIR.name), _AST_JAVA_BIN, ""
    javac = shutil.which("javac")
    java = shutil.which("java")
    if not javac or not java:
        return None, None, "JDK 17+ (javac/java) not found on PATH for Caliber AST verification"
    td = tempfile.TemporaryDirectory(prefix="cc-caliber-ast-")
    try:
        helper_src = Path(td.name) / "CaliberThemeAstCheck.java"
        helper_src.write_text(_AST_HELPER_JAVA, encoding="utf-8")
        proc = subprocess.run(
            [
                javac,
                "--release",
                "17",
                "-encoding",
                "UTF-8",
                "-Xlint:-options",
                "-d",
                td.name,
                str(helper_src),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        td.cleanup()
        return None, None, f"Failed to execute javac for CaliberThemeAstCheck: {exc}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        td.cleanup()
        return None, None, f"Failed to compile CaliberThemeAstCheck: {detail}"
    _AST_DIR = td
    _AST_JAVA_BIN = java
    if not _AST_ATEXIT_REGISTERED:
        atexit.register(_cleanup_ast_helper)
        _AST_ATEXIT_REGISTERED = True
    return Path(td.name), java, ""


def _ensure_ast_worker_locked() -> tuple[subprocess.Popen[str] | None, str]:
    global _AST_PROC, _AST_STDERR_THREAD
    if _AST_PROC is not None and _AST_PROC.poll() is None:
        return _AST_PROC, ""
    _stop_ast_worker_locked()
    helper_dir, java_bin, init_err = _ensure_ast_helper_locked()
    if init_err or helper_dir is None or java_bin is None:
        return None, init_err
    _AST_STDERR_TAIL.clear()
    try:
        proc = subprocess.Popen(
            [java_bin, "-cp", str(helper_dir), "CaliberThemeAstCheck", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        _AST_PROC = proc
        if proc.stderr is not None:
            t = threading.Thread(target=_drain_stderr, args=(proc.stderr, _AST_STDERR_TAIL), daemon=True)
            t.start()
            _AST_STDERR_THREAD = t
    except OSError as exc:
        _stop_ast_worker_locked()
        return None, f"Failed to execute CaliberThemeAstCheck: {exc}"
    return _AST_PROC, ""


def _read_batch_response(proc: subprocess.Popen[str], timeout: float) -> list[str]:
    assert proc.stdout is not None
    result_q: queue.Queue[tuple[list[str] | None, Exception | None]] = queue.Queue(maxsize=1)

    def _reader() -> None:
        lines: list[str] = []
        try:
            while True:
                raw = proc.stdout.readline()  # type: ignore[union-attr]
                if raw == "":
                    raise EOFError("CaliberThemeAstCheck batch worker exited unexpectedly")
                line = raw.rstrip("\r\n")
                if line == "END":
                    result_q.put((lines, None))
                    return
                lines.append(line)
        except Exception as exc:
            result_q.put((None, exc))

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    try:
        lines, err = result_q.get(timeout=timeout)
    except queue.Empty as exc:
        raise subprocess.TimeoutExpired(["java", "CaliberThemeAstCheck", "--batch"], timeout) from exc
    if err is not None:
        raise err
    assert lines is not None
    return lines


def _run_ast_check(
    *,
    tp_path: Path | None,
    gm_path: Path | None,
    ma_path: Path | None,
    mr_path: Path | None = None,
) -> tuple[dict[str, list[str]], str]:
    tokens: list[str] = []
    for flag, path in (
        ("--palette", tp_path),
        ("--guide", gm_path),
        ("--main", ma_path),
        ("--mirror", mr_path),
    ):
        if path is not None:
            encoded = base64.b64encode(str(path).encode("utf-8")).decode("ascii")
            tokens.extend([flag, encoded])
    if not tokens:
        return {}, ""
    req_line = " ".join(tokens) + "\n"
    with _AST_LOCK:
        proc, init_err = _ensure_ast_worker_locked()
        if init_err or proc is None or proc.stdin is None:
            return {}, init_err
        try:
            proc.stdin.write(req_line)
            proc.stdin.flush()
            lines = _read_batch_response(proc, _AST_BATCH_TIMEOUT_SEC)
        except (subprocess.TimeoutExpired, OSError, EOFError) as exc:
            _stop_ast_worker_locked()
            detail = _format_stderr_tail()
            return {}, f"Failed to execute CaliberThemeAstCheck: {exc}{detail}"
        except BaseException:
            _stop_ast_worker_locked()
            raise
    out: dict[str, list[str]] = {}
    for line in lines:
        if line.startswith("BATCH_ERR:"):
            return {}, f"CaliberThemeAstCheck batch protocol error: {line.split(':', 1)[1]}"
        if ":" in line:
            key, val = line.split(":", 1)
            out.setdefault(key, []).append(val)
    return out, ""


def _expand_hex(raw: str) -> str:
    h = raw.upper()
    if len(h) == 3:
        return "".join(ch * 2 for ch in h)
    if len(h) == 4:
        return "".join(ch * 2 for ch in h[:3])
    if len(h) == 8:
        return h[2:]
    return h


def _parse_int_chan(tok: str) -> int:
    return int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)


def _composite_hex(fg_argb: str, bg_hex: str) -> str:
    h = fg_argb.lstrip("#").upper()
    if len(h) == 8:
        a = int(h[0:2], 16) / 255.0
        fg = [int(h[i : i + 2], 16) for i in (2, 4, 6)]
    else:
        a = 1.0
        fg = [int(h[i : i + 2], 16) for i in (0, 2, 4)]
    bh = bg_hex.lstrip("#")[-6:]
    bg = [int(bh[i : i + 2], 16) for i in (0, 2, 4)]
    comp = [round(a * fg[i] + (1.0 - a) * bg[i]) for i in range(3)]
    return f"#{comp[0]:02X}{comp[1]:02X}{comp[2]:02X}"


def _rel_lum(hex_str: str) -> float:
    h = hex_str.lstrip("#")[-6:]
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(fg: str, bg: str) -> float:
    l1, l2 = sorted((_rel_lum(fg), _rel_lum(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def _scan_forbidden_colors(txt: str, label: str, forbidden_set: set[str], errs: list[str]) -> None:
    for m in _HEX_TOKEN_RE.finditer(txt):
        raw = m.group(1) or m.group(2)
        if not raw:
            continue
        norm = raw.replace("_", "")
        if len(norm) not in (3, 4, 6, 8):
            continue
        hx = _expand_hex(norm)
        if hx in forbidden_set:
            errs.append(f"{label}: forbidden hex #{hx}")
    for m in _COLOR_RGB_RE.finditer(txt):
        r, g, b = (_parse_int_chan(m.group(i)) for i in (1, 2, 3))
        if all(0 <= c <= 255 for c in (r, g, b)):
            hx = f"{r:02X}{g:02X}{b:02X}"
            if hx in forbidden_set:
                errs.append(f"{label}: forbidden rgb/argb #{hx}")


def check_repo(repo_root: Path) -> list[str]:
    errs: list[str] = []
    java_dir = repo_root / "android-app/src/main/java"
    java_files = sorted(java_dir.rglob("*.java")) if java_dir.is_dir() else []
    for jf in java_files:
        if jf.name == "Math.java":
            errs.append(f"Shadowing java.lang.Math forbidden: {jf.relative_to(repo_root)}")
    res_dir = repo_root / "android-app/src/main/res"
    xml_files = sorted(
        [
            *(res_dir.glob("drawable/*.xml") if (res_dir / "drawable").is_dir() else []),
            *(res_dir.glob("values*/styles.xml") if res_dir.is_dir() else []),
            *(res_dir.glob("values*/colors.xml") if res_dir.is_dir() else []),
            *(res_dir.glob("values/strings.xml") if res_dir.is_dir() else []),
        ]
    )
    brand_dir = repo_root / "docs/brand"
    svg_files = sorted(brand_dir.glob("*.svg")) if brand_dir.is_dir() else []
    targets = [
        *java_files,
        *xml_files,
        repo_root / "desktop-agent/guide_hud.py",
        repo_root / "desktop-agent/desktop_companion_ui.py",
        repo_root / "desktop-agent/caliber_desktop_kit.py",
        *svg_files,
    ]
    forbidden_set = set(FORBIDDEN_HEXES)
    for p in targets:
        if not p.is_file():
            errs.append(f"Missing required UI file: {p.relative_to(repo_root)}")
            continue
        _scan_forbidden_colors(p.read_text(encoding="utf-8"), str(p.relative_to(repo_root)), forbidden_set, errs)

    pkg_dir = repo_root / "android-app/src/main/java/org/automatest/chaoscontrol"
    tp_path = pkg_dir / "ThemePalette.java"
    gm_path = pkg_dir / "ChaosGuideOverlayManager.java"
    ma_path = pkg_dir / "MainActivity.java"
    mr_path = pkg_dir / "LiveScreenMirrorActivity.java"

    ast_res, ast_err = _run_ast_check(
        tp_path=tp_path if tp_path.is_file() else None,
        gm_path=gm_path if gm_path.is_file() else None,
        ma_path=ma_path if ma_path.is_file() else None,
        mr_path=mr_path if mr_path.is_file() else None,
    )
    if ast_err:
        errs.append(ast_err)

    palettes: dict[str, dict[str, str]] = {}
    if not tp_path.is_file():
        errs.append("Missing required UI file: android-app/src/main/java/org/automatest/chaoscontrol/ThemePalette.java")
    elif not ast_err:
        if ast_res.get("PALETTE_ANDROID_IMPORT"):
            errs.append("ThemePalette.java must remain pure-JDK (zero android.* imports)")
        for pe in ast_res.get("PALETTE_ERR", []):
            errs.append(f"ThemePalette.java: {pe}")
        all_tokens: set[str] = set()
        for fn_name in ("dark", "light"):
            rows = ast_res.get(f"PALETTE_{fn_name.upper()}", [])
            if len(rows) != 1:
                if not ast_res.get("PALETTE_ERR"):
                    errs.append(f"ThemePalette.java: missing {fn_name}() palette output")
                continue
            argb = [h.upper() for h in rows[0].split(",") if h]
            if len(argb) != 26:
                errs.append(f"ThemePalette.java: expected 26 ARGB tokens in {fn_name}(), got {len(argb)}")
                continue
            for idx, tok in enumerate(argb):
                if idx != 19 and not tok.startswith("FF"):
                    errs.append(f"ThemePalette.java: {fn_name}() token[{idx}] must be opaque (0xFF alpha), got 0x{tok}")
                if tok[-6:] in forbidden_set:
                    errs.append(f"ThemePalette.java: {fn_name}() forbidden hex #{tok[-6:]}")
            all_tokens.update(argb)
            hexes = [f"#{h[-6:]}" for h in argb]
            (
                bg_page, bg_card, bg_input, bg_console, border,
                text_p, text_s, accent, on_accent,
                ok_bg, ok_fg, warn_bg, warn_fg, err_bg, err_fg,
                console_fg, btn_s_bg, btn_s_st, btn_s_fg,
                _hud_bg_rgb, hud_fg, hud_st,
                sw_th_on, sw_th_off, sw_tr_on, sw_tr_off,
            ) = hexes
            # Worst-case alpha-composited HUD pill background (dark over #FFFFFF, light over #000000).
            hud_bg_worst = _composite_hex(argb[19], "#FFFFFF" if fn_name == "dark" else "#000000")
            palettes[fn_name] = {
                "bgPage": bg_page,
                "bgCard": bg_card,
                "bgConsole": bg_console,
                "textPrimary": text_p,
                "border": border,
                "accentPrimary": accent,
                "accentOnPrimary": on_accent,
                "pillOkBg": ok_bg,
                "pillWarnBg": warn_bg,
                "pillErrBg": err_bg,
                "hudPillFg": hud_fg,
                "hudPillBgWorst": hud_bg_worst,
                "hudLabelStroke": hud_st,
            }
            for label, fg, bg, min_r in (
                (f"{fn_name}.textPrimary/bgPage", text_p, bg_page, 4.5),
                (f"{fn_name}.textPrimary/bgCard", text_p, bg_card, 4.5),
                (f"{fn_name}.textSecondary/bgPage", text_s, bg_page, 4.5),
                (f"{fn_name}.textSecondary/bgCard", text_s, bg_card, 4.5),
                (f"{fn_name}.consoleFg/bgConsole", console_fg, bg_console, 4.5),
                (f"{fn_name}.accentOnPrimary/accent", on_accent, accent, 4.5),
                (f"{fn_name}.pillOk", ok_fg, ok_bg, 4.5),
                (f"{fn_name}.pillWarn", warn_fg, warn_bg, 4.5),
                (f"{fn_name}.pillErr", err_fg, err_bg, 4.5),
                (f"{fn_name}.btnSecondaryFg/Bg", btn_s_fg, btn_s_bg, 4.5),
                (f"{fn_name}.hudPillFg/WorstBg", hud_fg, hud_bg_worst, 4.5),
                (f"{fn_name}.border/bgPage", border, bg_page, 3.0),
                (f"{fn_name}.border/bgCard", border, bg_card, 3.0),
                (f"{fn_name}.border/bgInput", border, bg_input, 3.0),
                (f"{fn_name}.border/bgConsole", border, bg_console, 3.0),
                (f"{fn_name}.btnSecondaryStroke/Bg", btn_s_st, btn_s_bg, 3.0),
                (f"{fn_name}.switchThumbChecked/TrackChecked", sw_th_on, sw_tr_on, 3.0),
                (f"{fn_name}.switchTrackChecked/bgCard", sw_tr_on, bg_card, 3.0),
                (f"{fn_name}.switchTrackChecked/bgPage", sw_tr_on, bg_page, 3.0),
                (f"{fn_name}.switchThumbUnchecked/TrackUnchecked", sw_th_off, sw_tr_off, 3.0),
                (f"{fn_name}.switchTrackUnchecked/bgCard", sw_tr_off, bg_card, 3.0),
                (f"{fn_name}.switchTrackUnchecked/bgPage", sw_tr_off, bg_page, 3.0),
                *(
                    (
                        (f"{fn_name}.switchThumbChecked/bgCard", sw_th_on, bg_card, 3.0),
                        (f"{fn_name}.switchThumbUnchecked/bgCard", sw_th_off, bg_card, 3.0),
                    )
                    if fn_name == "dark"
                    else ()
                ),
                (f"{fn_name}.accentPrimary/bgPage", accent, bg_page, 3.0),
                (f"{fn_name}.accentPrimary/bgCard", accent, bg_card, 3.0),
                (f"{fn_name}.accentPrimary/hudPillBgWorst", accent, hud_bg_worst, 3.0),
                (f"{fn_name}.hudLabelStroke/WorstBg", hud_st, hud_bg_worst, 3.0),
            ):
                ratio = _contrast(fg, bg)
                if ratio < min_r:
                    errs.append(f"WCAG contrast fail for {label}: {fg} on {bg} = {ratio:.2f}:1 < {min_r}:1")
        if all_tokens:
            for req in ("FFE11D48", "FF162033", "FF0F172A", "FFF8FAFC", "FF526378", "FF64748B", "FFFFFFFF"):
                if req not in all_tokens:
                    errs.append(f"ThemePalette.java missing Caliber v2.0 token 0x{req}")
        dark_p = palettes.get("dark")
        if dark_p:
            for dk, exp in (
                ("bgPage", "#0F172A"),
                ("bgCard", "#162033"),
                ("bgConsole", "#0F172A"),
                ("textPrimary", "#FFFFFF"),
                ("border", "#64748B"),
                ("accentPrimary", "#E11D48"),
                ("pillOkBg", "#162033"),
                ("pillWarnBg", "#162033"),
                ("pillErrBg", "#162033"),
            ):
                if dark_p[dk] != exp:
                    errs.append(f"ThemePalette.dark().{dk} must be {exp}, got {dark_p[dk]}")
        light_p = palettes.get("light")
        if light_p:
            for lk, exp in (
                ("bgPage", "#FFFFFF"),
                ("bgConsole", "#FFFFFF"),
                ("bgCard", "#F8FAFC"),
                ("textPrimary", "#0F172A"),
                ("border", "#526378"),
                ("hudPillFg", "#0F172A"),
            ):
                if light_p[lk] != exp:
                    errs.append(f"ThemePalette.light().{lk} must be {exp}, got {light_p[lk]}")

    if not gm_path.is_file():
        errs.append("Missing required UI file: android-app/src/main/java/org/automatest/chaoscontrol/ChaosGuideOverlayManager.java")
    else:
        gm_txt = gm_path.read_text(encoding="utf-8")
        for req in ("public void refreshTheme()", "labelFillPaint", "labelStrokePaint", "hudPillBg", "hudPillFg"):
            if req not in gm_txt:
                errs.append(f"ChaosGuideOverlayManager.java missing {req!r}")
        if re.search(r"0xDD0F172A\b", gm_txt, re.I):
            errs.append("ChaosGuideOverlayManager.java still hardcodes 0xDD0F172A Stop Guide pill")
        dark_pal = palettes.get("dark")
        if not ast_err and dark_pal and _contrast(dark_pal["accentPrimary"], dark_pal["hudPillBgWorst"]) < 3.0:
            if ast_res.get("GUIDE_ERR") or ast_res.get("GUIDE_OK") != ["hudLabelStroke"]:
                detail = "; ".join(ast_res.get("GUIDE_ERR", [])) or "AST check did not confirm hudLabelStroke"
                errs.append(
                    "ChaosGuideOverlayManager.styleStopPill() must frame dark Stop Guide pill with "
                    f"pal.hudLabelStroke (dark accentPrimary/hudPillBg < 3.0:1): {detail}"
                )
        if not ast_err and (ast_res.get("GUIDE_TYPE_ERR") or ast_res.get("GUIDE_TYPE_OK") != ["2"]):
            detail = "; ".join(ast_res.get("GUIDE_TYPE_ERR", [])) or "AST check did not confirm 3-size typography"
            errs.append(f"ChaosGuideOverlayManager typography gate failed: {detail}")
        if not ast_err and (ast_res.get("GUIDE_DISMISS_ERR") or ast_res.get("GUIDE_DISMISS_OK") != ["1"]):
            detail = "; ".join(ast_res.get("GUIDE_DISMISS_ERR", [])) or "AST check did not confirm dismiss control"
            errs.append(f"ChaosGuideOverlayManager dismiss control gate failed: {detail}")

    gh_path = repo_root / "desktop-agent/guide_hud.py"
    if gh_path.is_file():
        gh_txt = gh_path.read_text(encoding="utf-8")
        if 'HUD_PILL_FG_LIGHT = "#181D27"' not in gh_txt:
            errs.append("guide_hud.py must set HUD_PILL_FG_LIGHT = '#181D27'")

    # Launcher-name parity: Android app_name and qs_tile_label must be "Chaos Control".
    strings_xml = repo_root / "android-app/src/main/res/values/strings.xml"
    if not strings_xml.is_file():
        errs.append("Missing required strings.xml for launcher-name parity check")
    else:
        try:
            s_root = ET.parse(strings_xml).getroot()
            s_map = {
                el.attrib.get("name", ""): (el.text or "").strip()
                for el in s_root.findall("string")
            }
            for s_key in ("app_name", "qs_tile_label"):
                if s_map.get(s_key) != "Chaos Control":
                    errs.append(
                        f"android-app/src/main/res/values/strings.xml: {s_key} must be 'Chaos Control', got {s_map.get(s_key)!r}"
                    )
        except ET.ParseError as exc:
            errs.append(f"android-app/src/main/res/values/strings.xml: XML parse error: {exc}")

    # Desktop companion title/header parity check.
    dcu_path = repo_root / "desktop-agent/desktop_companion_ui.py"
    if dcu_path.is_file():
        dcu_txt = dcu_path.read_text(encoding="utf-8")
        for req_tok in ('APP_DISPLAY_NAME = "Chaos Control"', "<title>Chaos Control</title>", ">Chaos Control<"):
            if req_tok not in dcu_txt:
                errs.append(f"desktop-agent/desktop_companion_ui.py missing {req_tok!r}")

    # DayNight XML checks
    for rel, exp_bg, exp_tp, exp_ts in (
        ("android-app/src/main/res/values/styles.xml", "#FFFFFF", "#0F172A", "#475569"),
        ("android-app/src/main/res/values-night/styles.xml", "#0F172A", "#F2F5F8", "#94A3B8"),
    ):
        sp = repo_root / rel
        if sp.is_file():
            root = ET.parse(sp).getroot()
            st = root.find("./style[@name='ChaosControlTheme']")
            items = {el.attrib["name"]: (el.text or "").strip() for el in (st.findall("item") if st is not None else [])}
            for bk in ("android:windowBackground", "android:statusBarColor", "android:navigationBarColor"):
                if items.get(bk) != exp_bg:
                    errs.append(f"{rel}: {bk} != {exp_bg}")
            if items.get("android:textColorPrimary") != exp_tp:
                errs.append(f"{rel}: android:textColorPrimary != {exp_tp}")
            if items.get("android:textColorSecondary") != exp_ts:
                errs.append(f"{rel}: android:textColorSecondary != {exp_ts}")

    # Dark SVG checks: strip CSS comments, check grouped selectors, inline style/fill (attr-order independent)
    arch_svg = repo_root / "docs/brand/bridge-architecture.svg"
    if arch_svg.is_file():
        arch_txt = _XML_COMMENT_RE.sub("", arch_svg.read_text(encoding="utf-8"))
        css_chunks = []
        for m in re.finditer(r"<style\b[^>]*>(.*?)</style>", arch_txt, re.I | re.S):
            chunk = m.group(1).replace("<![CDATA[", "").replace("]]>", "")
            css_chunks.append(_CSS_COMMENT_RE.sub("", chunk))
        css_txt = "\n".join(css_chunks)
        for cls in (".bg", ".card", ".card-core", ".badge-navy"):
            found_fills: list[str] = []
            for rm in re.finditer(r"([^{}]+)\{([^{}]+)\}", css_txt):
                sels = [s.strip() for s in rm.group(1).split(",")]
                if cls in sels:
                    for fm in re.finditer(r"fill\s*:\s*([^;}]+)", rm.group(2), re.I):
                        val = re.sub(r"\s*!important\s*$", "", fm.group(1).strip(), flags=re.I)
                        found_fills.append(val)
            if not found_fills:
                errs.append(f"docs/brand/bridge-architecture.svg: missing fill rule for {cls}")
            else:
                last_fill = found_fills[-1].upper()
                if cls == ".bg" and last_fill != "#0F172A":
                    errs.append(f"docs/brand/bridge-architecture.svg: .bg must be #0F172A Stealth Obsidian, got {last_fill}")
                if "00335C" in last_fill or re.search(r"rgb\(\s*0\s*,\s*51\s*,\s*92\s*\)", last_fill, re.I):
                    errs.append(f"docs/brand/bridge-architecture.svg: {cls} must use Obsidian fill, not #00335C")
        for rm in re.finditer(r"<rect\b([^>]*)>", arch_txt, re.I):
            attrs = rm.group(1)
            cm = re.search(r'''class\s*=\s*["']([^"']+)["']''', attrs, re.I)
            if cm:
                classes = set(cm.group(1).split())
                if classes & {"bg", "card", "card-core", "badge-navy"}:
                    if re.search(r"(?:00335C|rgb\(\s*0\s*,\s*51\s*,\s*92\s*\))", attrs, re.I):
                        errs.append("docs/brand/bridge-architecture.svg: inline #00335C fill on dark card/badge rect")
                if "bg" in classes:
                    inline_fill = re.search(r'''\bfill\s*=\s*["']([^"']+)["']''', attrs, re.I)
                    if inline_fill and inline_fill.group(1).strip().upper() != "#0F172A":
                        errs.append(f"docs/brand/bridge-architecture.svg: inline .bg fill must be #0F172A, got {inline_fill.group(1).strip()}")
                    style_attr = re.search(r'''\bstyle\s*=\s*["']([^"']+)["']''', attrs, re.I)
                    if style_attr:
                        for sm in re.finditer(r"fill\s*:\s*([^;}]+)", style_attr.group(1), re.I):
                            sval = re.sub(r"\s*!important\s*$", "", sm.group(1).strip(), flags=re.I)
                            if sval.upper() != "#0F172A":
                                errs.append(f"docs/brand/bridge-architecture.svg: inline .bg style fill must be #0F172A, got {sval}")
    lockup_svg = repo_root / "docs/brand/lockup-dark.svg"
    if lockup_svg.is_file():
        lockup_root = ET.fromstring(lockup_svg.read_text(encoding="utf-8"))
        ns_free = lambda el: el.tag.rsplit("}", 1)[-1]
        canvas_ok = any(
            ns_free(el) == "rect"
            and el.attrib.get("width") == "2400"
            and el.attrib.get("height") == "1024"
            and el.attrib.get("fill", "").upper() == "#0F172A"
            for el in lockup_root
        )
        if not canvas_ok:
            errs.append("docs/brand/lockup-dark.svg root canvas rect must be 2400x1024 #0F172A Stealth Obsidian")

    if not ma_path.is_file():
        errs.append("Missing required UI file: android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java")
    else:
        ma_txt = ma_path.read_text(encoding="utf-8")
        if re.search(r"(?:consoleView|traceView)\s*\.\s*setTextColor\s*\(\s*0xFFE2E8F0\s*\)", ma_txt, re.I):
            errs.append("MainActivity.java still hardcodes consoleView/traceView setTextColor(0xFFE2E8F0)")
        if re.search(r"0xFF(?:0A2239|334155)\b", ma_txt, re.I):
            errs.append("MainActivity.java retains legacy hardcoded button colors")
        refresh_calls = len(re.findall(r"ChaosGuideOverlayManager\.get\(this\)\.refreshTheme\(", ma_txt))
        if refresh_calls < 3:
            errs.append(f"MainActivity.java expected >=3 refreshTheme() call sites, found {refresh_calls}")
        if not ast_err and (ast_res.get("SWITCH_ERR") or ast_res.get("SWITCH_OK") != ["4"]):
            detail = "; ".join(ast_res.get("SWITCH_ERR", [])) or "AST check did not confirm Switch styling"
            errs.append(f"MainActivity.styleSwitch()/applyThemeInPlace() failed Switch AST check: {detail}")
        if not ast_err and (ast_res.get("MAIN_TYPE_ERR") or ast_res.get("MAIN_TYPE_OK") != ["3"]):
            detail = "; ".join(ast_res.get("MAIN_TYPE_ERR", [])) or "AST check did not confirm 3-size typography"
            errs.append(f"MainActivity typography gate failed: {detail}")
        if not ast_err and (ast_res.get("MAIN_FRAME_ERR") or ast_res.get("MAIN_FRAME_OK") != ["1"]):
            detail = "; ".join(ast_res.get("MAIN_FRAME_ERR", [])) or "AST check did not confirm neutral framing"
            errs.append(f"MainActivity neutral framing gate failed: {detail}")
        if not ast_err and (ast_res.get("MAIN_DISMISS_ERR") or ast_res.get("MAIN_DISMISS_OK") != ["2"]):
            detail = "; ".join(ast_res.get("MAIN_DISMISS_ERR", [])) or "AST check did not confirm dialog dismiss controls"
            errs.append(f"MainActivity dialog dismiss control gate failed: {detail}")
        if not ast_err and (ast_res.get("MAIN_CTA_ERR") or ast_res.get("MAIN_CTA_OK") != ["1"]):
            detail = "; ".join(ast_res.get("MAIN_CTA_ERR", [])) or "AST check did not confirm single-primary-CTA/calm pills"
            errs.append(f"MainActivity single-primary-CTA/calm-pill gate failed: {detail}")
        dark_pal = palettes.get("dark")
        if not ast_err and dark_pal and (
            _contrast(dark_pal["accentPrimary"], dark_pal["bgCard"]) < 3.0
            or _contrast(dark_pal["accentPrimary"], dark_pal["bgPage"]) < 3.0
        ):
            main_ok = ast_res.get("MAIN_OK", [])
            matched_tok = (
                main_ok[0]
                if not ast_res.get("MAIN_ERR") and len(main_ok) == 1 and main_ok[0] in ("border", "accentOnPrimary")
                else None
            )
            if not matched_tok:
                detail = "; ".join(ast_res.get("MAIN_ERR", [])) or "AST check did not confirm border/accentOnPrimary"
                errs.append(
                    "MainActivity.stylePrimaryButton() must frame dark primary button with "
                    f"p.border or p.accentOnPrimary (dark accentPrimary/bgCard|bgPage < 3.0:1): {detail}"
                )
            else:
                tok_hex = dark_pal[matched_tok]
                for bg_key in ("bgCard", "bgPage"):
                    ratio = _contrast(tok_hex, dark_pal[bg_key])
                    if ratio < 3.0:
                        errs.append(
                            f"WCAG contrast fail for dark.stylePrimaryButtonStroke/{bg_key}: "
                            f"{tok_hex} on {dark_pal[bg_key]} = {ratio:.2f}:1 < 3.0:1"
                        )

    if not mr_path.is_file():
        errs.append("Missing required UI file: android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java")
    elif not ast_err:
        if ast_res.get("MIRROR_TYPE_ERR") or ast_res.get("MIRROR_TYPE_OK") != ["3"]:
            detail = "; ".join(ast_res.get("MIRROR_TYPE_ERR", [])) or "AST check did not confirm 3-size typography"
            errs.append(f"LiveScreenMirrorActivity typography gate failed: {detail}")
        if ast_res.get("MIRROR_FRAME_ERR") or ast_res.get("MIRROR_FRAME_OK") != ["1"]:
            detail = "; ".join(ast_res.get("MIRROR_FRAME_ERR", [])) or "AST check did not confirm neutral framing"
            errs.append(f"LiveScreenMirrorActivity neutral framing gate failed: {detail}")
        if ast_res.get("MIRROR_PILL_ERR") or ast_res.get("MIRROR_PILL_OK") != ["1"]:
            detail = "; ".join(ast_res.get("MIRROR_PILL_ERR", [])) or "AST check did not confirm calm dark telemetry pill"
            errs.append(f"LiveScreenMirrorActivity calm pill gate failed: {detail}")

    return errs


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    errs = check_repo(repo_root)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print("OK: Caliber Design System v2.0 UI theme gate passed (0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
